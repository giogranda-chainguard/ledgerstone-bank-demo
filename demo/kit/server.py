#!/usr/bin/env python3
"""Local before/after demo console with live rebuilds.

  ./kit up          start the console on 127.0.0.1 (prints the URL to open)
  ./kit doctor      check tools, sign-ins and settings
  ./kit warm        build and scan every switch combination ahead of the demo
  ./kit rescan      rescan the images already built (after a grype update), no rebuild
  ./kit ci-secrets  store Libraries pull tokens as GitHub repo secrets (asks first)

The server only ever runs a fixed set of actions: compose, docker build, grype,
docker run (the services, plus the networkless breach check), git push to
demo/* branches, and gh run watch. It listens on
127.0.0.1 only, and every API call needs the session key printed at start-up,
so no other web page can drive it. Pull tokens stay in this process and are
redacted from every log line the browser sees.

Stdlib only; Python 3.9+. Needs docker, grype, chainctl, git and gh. With cpc
(container-provenance-check) on PATH it also measures how each base image is built
and signed; that reads the registry, Rekor and the distribution's package archive.
"""
from concurrent.futures import ThreadPoolExecutor
import datetime as dt, http.server, json, os, re, secrets, shutil, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import compose as C  # noqa: E402

ROOT = C.ROOT
STATE_DIR = os.path.join(ROOT, ".kit")
RESULTS_DIR = os.path.join(STATE_DIR, "results")
WORK_DIR = os.path.join(STATE_DIR, "work")
STATE_FILE = os.path.join(STATE_DIR, "state.json")
# Base-image provenance, by image reference. Kept out of RESULTS_DIR: every file there is a build.
PROV_FILE = os.path.join(STATE_DIR, "provenance.json")
PROV_TTL_H = 24
ECO = {"payments-api": "java", "fraud-scoring": "python"}
PORTS = {"payments-api": (18080, 8080), "fraud-scoring": (18000, 8000)}
CFG = C.load_config()


def now():
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


# --- pull tokens -------------------------------------------------------------

class Tokens:
    """Libraries pull tokens, minted on demand and kept in memory only."""

    def __init__(self):
        self.lock = threading.Lock()
        self.env = {}
        self.minted = {}

    def ttl_seconds(self):
        m = re.fullmatch(r"(\d+)([hm])", CFG["token_ttl"])
        return int(m.group(1)) * (3600 if m.group(2) == "h" else 60) if m else 8 * 3600

    def ensure(self, eco, log=print, ttl=None):
        with self.lock:
            fresh = time.time() - self.minted.get(eco, 0) < self.ttl_seconds() - 1800
            if ttl is None and fresh and f"CHAINGUARD_{eco.upper()}_TOKEN" in self.env:
                return
            if not CFG["org"]:
                raise RuntimeError("Set [chainguard] org in kit.ini first.")
            log(f"minting a {eco} Libraries pull token for {CFG['org']} (ttl {ttl or CFG['token_ttl']})")
            r = subprocess.run(["chainctl", "auth", "pull-token", f"--parent={CFG['org']}",
                                f"--repository={eco}", f"--ttl={ttl or CFG['token_ttl']}", "--output", "env"],
                               capture_output=True, text=True)
            got = dict(re.findall(r"^(?:export\s+)?(CHAINGUARD_\w+)=['\"]?([^'\"\n]+)", r.stdout, re.M))
            if r.returncode != 0 or f"CHAINGUARD_{eco.upper()}_TOKEN" not in got:
                raise RuntimeError("Could not mint a pull token. Is chainctl signed in "
                                   f"(chainctl auth login) and can it see {CFG['org']}?")
            self.env.update(got)
            self.minted[eco] = time.time()

    def redact(self, text):
        for k, v in self.env.items():
            if v and k.endswith("TOKEN"):
                text = text.replace(v, "[redacted]")
        return text


TOKENS = Tokens()


# --- jobs --------------------------------------------------------------------

class Job:
    def __init__(self, kind, title):
        self.id = secrets.token_hex(4)
        self.kind, self.title = kind, title
        self.status = "running"
        self.lines = []
        self.steps = []
        self.started, self.finished = now(), None
        self.result = None

    def log(self, msg):
        for line in str(msg).rstrip("\n").split("\n"):
            self.lines.append(TOKENS.redact(line))
        with EVENTS:
            EVENTS.notify_all()

    def step(self, name, status="running"):
        for s in self.steps:
            if s["name"] == name:
                s["status"] = status
                break
        else:
            self.steps.append({"name": name, "status": status})
        with EVENTS:
            EVENTS.notify_all()

    def view(self, since=0):
        return {"id": self.id, "kind": self.kind, "title": self.title, "status": self.status,
                "steps": self.steps, "started": self.started, "finished": self.finished,
                "lines": self.lines[since:], "seq": len(self.lines), "result": self.result}


EVENTS = threading.Condition()
JOB_LOCK = threading.Lock()
JOB = {"cur": None}


def start_job(kind, title, fn, *args):
    if not JOB_LOCK.acquire(blocking=False):
        raise RuntimeError("Another job is still running.")
    job = Job(kind, title)
    JOB["cur"] = job

    def runner():
        try:
            job.result = fn(job, *args)
            job.status = "done"
        except Exception as e:  # surfaced to the console, never swallowed
            job.log(f"ERROR: {e}")
            job.status = "failed"
            for s in job.steps:
                if s["status"] == "running":
                    s["status"] = "failed"
        finally:
            job.finished = now()
            JOB_LOCK.release()
            with EVENTS:
                EVENTS.notify_all()

    threading.Thread(target=runner, daemon=True).start()
    return job


def sh(job, cmd, env=None, cwd=None, check=True, quiet=False):
    """Run a command, streaming its output into the job log."""
    if not quiet:
        job.log("$ " + " ".join(cmd))
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, **(env or {})}, cwd=cwd, bufsize=1)
    tail = []
    for line in p.stdout:
        tail = (tail + [line.rstrip()])[-40:]
        if not quiet:
            job.log(line)
    p.wait()
    if check and p.returncode != 0:
        raise RuntimeError(f"{cmd[0]} {cmd[1] if len(cmd) > 1 else ''} failed (exit {p.returncode}): "
                           + TOKENS.redact(" | ".join(l for l in tail if l)[-600:]))
    return p.returncode


# --- rebuild: compose, build, scan, run ---------------------------------------

def scan_image(tag):
    import capture  # demo/capture.py: the same scanner settings as the static console
    return capture.scan(tag, pull=False)


# --- provenance: how each service's base image is built and signed ---------------

def load_provenance():
    try:
        with open(PROV_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def runtime_refs(t):
    """The image each service runs on, for these switches: the last stage in its Dockerfile."""
    sup = C.supply(CFG, t)
    return [sup[svc]["images"][-1]["ref"] for svc in C.SERVICES]


def measure_provenance(refs, log, force=False):
    """Run cpc on each image not measured in the last PROV_TTL_H hours (or every one, with
    force). A live rebuild then reuses the result instead of waiting on Rekor and the archive."""
    if not shutil.which("cpc"):
        return False
    import capture
    data, changed = load_provenance(), False
    for ref in dict.fromkeys(refs):
        cur = data.get(ref) or {}
        try:
            age_h = (dt.datetime.now().astimezone() - dt.datetime.fromisoformat(cur["measured_at"])).total_seconds() / 3600
        except (KeyError, ValueError):
            age_h = None
        if not force and not cur.get("error") and age_h is not None and age_h < PROV_TTL_H:
            continue
        log(f"cpc {ref}")
        p = capture.provenance(ref)
        if p is None:
            continue
        data[ref], changed = p, True
        if p.get("error"):
            log(f"{ref}: cpc failed: {p['error']}")
        else:
            tr = p["traced"]
            log(f"{ref}: {p['signed']}, SLSA provenance {'yes' if p['slsa'] else 'no'}, "
                f"SBOM {p['sbom']['covered']}/{p['sbom']['packages']}, "
                f"packages traced {tr.get('verified', '-')}/{tr['total']}, "
                f"runtime outside packages: {', '.join(p['runtime_outside']) or 'none'}")
    if changed:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(PROV_FILE, "w") as f:
            json.dump(data, f, indent=1)
    return changed


def call(url, body=None, timeout=5):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"} if data else {})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, json.loads(r.read() or b"null"), round((time.time() - t0) * 1000)


PROBES = {
    "payments-api": ("POST /v1/payments", "/v1/payments",
                     {"debitAccount": "LS-0001-CHK", "creditAccount": "LS-7781-SAV", "amount": "2500.00", "rail": "ach"}),
    "fraud-scoring": ("POST /v1/score", "/v1/score", {"amount": 30000, "rail": "wire_international", "newPayee": True}),
}


def run_service(job, svc, tag):
    host_port, port = PORTS[svc]
    name = f"kit-{svc}"
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    sh(job, ["docker", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{host_port}:{port}", tag], quiet=True)
    label, path, body = PROBES[svc]
    url = f"http://127.0.0.1:{host_port}{path}"
    t0 = time.time()
    last = None
    while time.time() - t0 < 90:
        try:
            status, resp, ms = call(url, body)
            ready = round(time.time() - t0, 1)
            job.log(f"{svc}: {label} -> HTTP {status} in {ms} ms (ready after {ready}s)")
            return {"ok": 200 <= status < 300, "request": label, "status": status, "response": resp,
                    "latency_ms": ms, "ready_s": ready, "url": url}
        except Exception as e:
            last = e
            time.sleep(1)
    logs = subprocess.run(["docker", "logs", "--tail", "20", name], capture_output=True, text=True)
    job.log(logs.stdout + logs.stderr)
    return {"ok": False, "request": label, "error": str(last), "url": url}


def rebuild(job, toggles, run=True):
    t = C.normalize(toggles)
    iv = C.image_variant(t)
    work = os.path.join(WORK_DIR, iv)
    job.step("Compose files")
    os.makedirs(work, exist_ok=True)
    C.write_tree(CFG, t, work)
    job.log(f"composed {', '.join(C.diffs(CFG, t)) or 'today’s files'} into .kit/work/{iv}")
    job.step("Compose files", "done")
    env = {}
    if t["libraries"]:
        job.step("Pull tokens")
        for eco in ("java", "python"):
            TOKENS.ensure(eco, job.log)
        env = dict(TOKENS.env)
        job.step("Pull tokens", "done")
    out = {"variant": iv, "toggles": t, "built_at": now(), "services": {}}
    for svc in C.SERVICES:
        tag = f"kit/{svc}:{iv}"
        eco = ECO[svc].upper()
        sec = (["--secret", f"id=cg_user,env=CHAINGUARD_{eco}_IDENTITY_ID",
                "--secret", f"id=cg_pass,env=CHAINGUARD_{eco}_TOKEN"] if t["libraries"] else [])
        job.step(f"Build {svc}")
        t0 = time.time()
        cmd = ["docker", "build", "--progress=plain", "-t", tag, *sec, os.path.join(work, svc)]
        try:
            sh(job, cmd, env=env)
        except RuntimeError as e:
            # Libraries can answer a first-ever fetch with a transient 5xx; the
            # retry reuses every cached layer, so it costs seconds, not minutes.
            job.log(f"build failed, retrying once: {e}")
            sh(job, cmd, env=env)
        build_s = round(time.time() - t0)
        job.step(f"Build {svc}", "done")
        job.step(f"Scan {svc}")
        job.log(f"grype docker:{tag}")
        s = scan_image(tag)
        s["build_s"] = build_s
        job.log(f"{svc}: {s['total']} findings, {s['by_severity']['Critical']} critical, "
                f"{s['by_severity']['High']} high, {s['size_mb']} MB, {'shell' if s['has_shell'] else 'no shell'}")
        job.step(f"Scan {svc}", "done")
        out["services"][svc] = {"scan": s}
    if shutil.which("cpc"):
        job.step("Check how the base images are built")
        measure_provenance(runtime_refs(t), job.log)
        job.step("Check how the base images are built", "done")
    if run:
        for svc in C.SERVICES:
            job.step(f"Run {svc}")
            r = run_service(job, svc, f"kit/{svc}:{iv}")
            out["services"][svc]["run"] = r
            job.step(f"Run {svc}", "done" if r["ok"] else "failed")
    os.makedirs(RESULTS_DIR, exist_ok=True)
    with open(os.path.join(RESULTS_DIR, f"{iv}.json"), "w") as f:
        json.dump(out, f, indent=1)
    return {"variant": iv}


# --- assume breach: what would an attacker find inside each image? -------------

# What an attacker who gets code running in a container reaches for next.
# Each tool is started directly as the entrypoint (no shell needed), in a
# throwaway container with networking off; only its exit says whether it exists.
BREACH_TOOLS = [
    ("Shell", ["sh", "bash"]),
    ("Download tools", ["curl", "wget"]),
    ("Package managers", ["apt-get", "dpkg", "apk", "pip"]),
    ("Compilers and script tools", ["gcc", "perl"]),
    ("Remote access", ["ssh"]),
]
NOT_FOUND = ("executable file not found", "no such file or directory")


def tool_present(tag, tool):
    try:
        r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", tool, tag, "--version"],
                           capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return True  # it started and is waiting: it exists
    return not (r.returncode in (126, 127) and any(s in r.stderr.lower() for s in NOT_FOUND))


def breach_check(tag):
    insp = json.loads(subprocess.run(["docker", "image", "inspect", tag], capture_output=True, text=True,
                                     check=True).stdout)[0]
    user = (insp.get("Config") or {}).get("User") or ""
    root = user in ("", "0", "root") or user.startswith(("0:", "root:"))
    names = [t for _, ts in BREACH_TOOLS for t in ts]
    with ThreadPoolExecutor(max_workers=6) as ex:
        found = dict(zip(names, ex.map(lambda t: tool_present(tag, t), names)))
    return {"image": tag, "user": user or "root", "root": root, "checked_at": now(),
            "groups": [{"name": g, "tools": [{"name": t, "present": found[t]} for t in ts]} for g, ts in BREACH_TOOLS]}


def breach(job, toggles):
    variants = []
    for iv in (C.image_variant(C.BASELINE), C.image_variant(C.normalize(toggles))):
        if iv not in variants:
            variants.append(iv)
    for iv in variants:
        path = os.path.join(RESULTS_DIR, f"{iv}.json")
        if not os.path.exists(path):
            job.log(f"{iv}: not built yet, skipping (press Rebuild and run first)")
            continue
        with open(path) as f:
            res = json.load(f)
        for svc in C.SERVICES:
            tag = f"kit/{svc}:{iv}"
            job.step(f"{svc} {iv}")
            b = breach_check(tag)
            have = [t["name"] for g in b["groups"] for t in g["tools"] if t["present"]]
            job.log(f"{tag}: runs as {b['user']}; {', '.join(have) if have else 'none of the tools'} present")
            res["services"][svc]["breach"] = b
            job.step(f"{svc} {iv}", "done")
        with open(path, "w") as f:
            json.dump(res, f, indent=1)
    return {"variants": variants}


# --- CI: push the combination to a demo branch and follow the run --------------

def gh_json(cmd):
    r = subprocess.run(["gh", *cmd], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"gh {' '.join(cmd[:2])} failed: {r.stderr.strip()[:300]}")
    return json.loads(r.stdout or "null")


CI_SECRETS = [f"CHAINGUARD_{e}_{k}" for e in ("JAVA", "PYTHON") for k in ("IDENTITY_ID", "TOKEN")]
CI_TOKEN_TTL_H = 72  # ./kit ci-secrets mints tokens for this long


def ci_secret_problem(repo):
    """Why Run CI with Libraries on would fail on auth, or None. GitHub never shows a
    secret's value, but it does show when it was set, and the tokens expire after
    CI_TOKEN_TTL_H, so an old secret is an expired one."""
    got = {s["name"]: s.get("updatedAt") for s in gh_json(["secret", "list", "--repo", repo, "--json", "name,updatedAt"])}
    missing = [n for n in CI_SECRETS if n not in got]
    if missing:
        return f"{repo} is missing {', '.join(missing)}"
    oldest = min(dt.datetime.fromisoformat(got[n].replace("Z", "+00:00")) for n in CI_SECRETS)
    age_h = (dt.datetime.now(dt.timezone.utc) - oldest).total_seconds() / 3600
    if age_h >= CI_TOKEN_TTL_H - 1:
        return f"the Libraries pull tokens on {repo} were set {age_h / 24:.1f} days ago and have expired"
    return None


def run_ci(job, toggles):
    t = C.normalize(toggles)
    v = C.variant(t)
    repo = CFG["repo"]
    if not repo:
        raise RuntimeError("Set [github] repo in kit.ini first.")
    branch = f"{CFG['ci_branch_prefix']}{v}"
    if t["libraries"]:
        job.step("Check repo secrets")
        problem = ci_secret_problem(repo)
        if problem:
            raise RuntimeError(f"{problem[0].upper()}{problem[1:]}. Run ./kit ci-secrets, then try again.")
        job.step("Check repo secrets", "done")
    job.step("Commit the combination")
    wt = tempfile.mkdtemp(prefix="kit-ci-")
    try:
        sh(job, ["git", "-C", ROOT, "worktree", "add", "--detach", wt, "HEAD"])
        C.apply_to_checkout(CFG, t, wt)
        sh(job, ["git", "-C", wt, "add", "-A"])
        names = [k for k in C.SWITCHES if t[k]]
        msg = f"Demo: {CFG['short']} with {', '.join(names) if names else 'no Chainguard products'}"
        if subprocess.run(["git", "-C", wt, "diff", "--cached", "--quiet"]).returncode != 0:
            sh(job, ["git", "-C", wt, "commit", "-q", "-m", msg])
        else:
            sh(job, ["git", "-C", wt, "commit", "-q", "--allow-empty", "-m", msg])
        sha = subprocess.run(["git", "-C", wt, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        job.step("Commit the combination", "done")
        job.step("Push to GitHub")
        remote = subprocess.run(["git", "-C", ROOT, "ls-remote", "origin", f"refs/heads/{branch}"],
                                capture_output=True, text=True).stdout.split()
        lease = f"--force-with-lease=refs/heads/{branch}:{remote[0] if remote else ''}"
        sh(job, ["git", "-C", wt, "push", lease, "origin", f"HEAD:refs/heads/{branch}"])
        job.step("Push to GitHub", "done")
    finally:
        subprocess.run(["git", "-C", ROOT, "worktree", "remove", "--force", wt], capture_output=True)
        shutil.rmtree(wt, ignore_errors=True)
    job.step("Wait for the run")
    run = None
    for _ in range(60):
        runs = gh_json(["run", "list", "--repo", repo, "--branch", branch, "--limit", "5",
                        "--json", "databaseId,headSha,status,conclusion,url"])
        run = next((r for r in runs if r["headSha"] == sha), None)
        if run:
            break
        time.sleep(3)
    if not run:
        raise RuntimeError("No workflow run started. Check that Actions is enabled for the repo.")
    job.log(f"run {run['databaseId']}: {run['url']}")
    job.step("Wait for the run", "done")
    seen = {}
    while True:
        r = gh_json(["run", "view", str(run["databaseId"]), "--repo", repo, "--json", "status,conclusion,jobs,url"])
        for j in r.get("jobs", []):
            key = j["name"]
            state = j.get("conclusion") or j.get("status")
            if seen.get(key) != state:
                seen[key] = state
                job.step(f"CI: {key}", "done" if state == "success" else
                         "failed" if state in ("failure", "cancelled", "timed_out") else
                         "skipped" if state == "skipped" else "running")
                job.log(f"{key}: {state}")
            for s in j.get("steps", []):
                sk = f"{key}/{s['name']}"
                st = s.get("conclusion") or s.get("status")
                if seen.get(sk) != st and st in ("success", "failure", "skipped"):
                    seen[sk] = st
                    job.log(f"  {s['name']}: {st}")
        if r["status"] == "completed":
            result = {"variant": v, "branch": branch, "sha": sha, "url": r["url"], "conclusion": r["conclusion"],
                      "jobs": [{"name": j["name"], "conclusion": j.get("conclusion"), "url": j.get("url")}
                               for j in r.get("jobs", [])], "finished": now()}
            os.makedirs(RESULTS_DIR, exist_ok=True)
            with open(os.path.join(RESULTS_DIR, f"ci-{v}.json"), "w") as f:
                json.dump(result, f, indent=1)
            if r["conclusion"] != "success":
                raise RuntimeError(f"CI finished: {r['conclusion']}. See {r['url']}")
            return result
        time.sleep(5)


# --- state ---------------------------------------------------------------------

def load_state():
    try:
        with open(STATE_FILE) as f:
            return C.normalize(json.load(f).get("toggles", {}))
    except (OSError, ValueError):
        return dict(C.BASELINE)


def save_state(t):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(STATE_FILE, "w") as f:
        json.dump({"toggles": t}, f)


def results():
    out = {}
    if os.path.isdir(RESULTS_DIR):
        for name in os.listdir(RESULTS_DIR):
            if name.endswith(".json"):
                with open(os.path.join(RESULTS_DIR, name)) as f:
                    r = json.load(f)
                # Images and library sources follow from the switches the build used,
                # so older results get them too, without a rebuild.
                if "toggles" in r and "services" in r:
                    r["supply"] = C.supply(CFG, r["toggles"])
                out[name[:-5]] = r
    return out


def state_view():
    t = load_state()
    job = JOB["cur"]
    return {"config": {k: CFG[k] for k in ("customer", "short", "industry", "org", "repo", "registry", "pipeline")},
            "toggles": t, "variant": C.variant(t), "image_variant": C.image_variant(t),
            "baseline": C.image_variant(C.BASELINE), "diffs": C.diffs(CFG, t), "results": results(),
            "provenance": load_provenance(),
            "job": job.view(len(job.lines)) if job else None}


# --- HTTP ------------------------------------------------------------------------

KEY = secrets.token_urlsafe(18)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "kit"

    def log_message(self, *a):
        pass

    def allowed_host(self):
        port = self.server.server_address[1]
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def authed(self, q):
        return secrets.compare_digest(self.headers.get("X-Kit-Key") or (q.get("k") or [""])[0], KEY)

    def send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if not self.allowed_host():
            return self.send(403, {"error": "wrong host"})
        if u.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "console.html"), "rb") as f:
                return self.send(200, f.read(), "text/html; charset=utf-8")
        if not self.authed(q):
            return self.send(401, {"error": "missing or wrong session key; open the URL ./kit up printed"})
        if u.path == "/api/state":
            return self.send(200, state_view())
        if u.path == "/api/events":
            return self.events(int((q.get("since") or ["0"])[0]), (q.get("job") or [""])[0])
        self.send(404, {"error": "not found"})

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if not self.allowed_host() or not self.authed({}):
            return self.send(403, {"error": "forbidden"})
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            return self.send(415, {"error": "json only"})
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        try:
            if u.path == "/api/toggles":
                save_state(C.normalize(body.get("toggles", {})))
                return self.send(200, state_view())
            if u.path == "/api/rebuild":
                t = load_state()
                job = start_job("rebuild", f"Rebuild {C.image_variant(t)}", rebuild, t, True)
                return self.send(202, {"job": job.id})
            if u.path == "/api/breach":
                job = start_job("breach", "Assume breach", breach, load_state())
                return self.send(202, {"job": job.id})
            if u.path == "/api/ci":
                t = load_state()
                job = start_job("ci", f"CI {C.variant(t)}", run_ci, t)
                return self.send(202, {"job": job.id})
            if u.path == "/api/stop":
                for svc in C.SERVICES:
                    subprocess.run(["docker", "rm", "-f", f"kit-{svc}"], capture_output=True)
                return self.send(200, {"stopped": True})
        except RuntimeError as e:
            return self.send(409, {"error": str(e)})
        self.send(404, {"error": "not found"})

    def events(self, since, job_id):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            while True:
                job = JOB["cur"]
                if job and job.id != job_id:
                    job_id, since = job.id, 0
                if job:
                    v = job.view(since)
                    since = v["seq"]
                    self.wfile.write(f"data: {json.dumps(v)}\n\n".encode())
                else:
                    self.wfile.write(b": idle\n\n")
                self.wfile.flush()
                with EVENTS:
                    EVENTS.wait(timeout=15)
        except (BrokenPipeError, ConnectionResetError):
            pass


# --- commands ----------------------------------------------------------------------

def which(tool):
    return shutil.which(tool) is not None


def doctor():
    ok = True

    def check(label, good, hint="", required=True):
        nonlocal ok
        if required:
            ok &= bool(good)
        mark = "ok" if good else ("!!" if required else "--")
        print(f"  [{mark}] {label}" + ("" if good else f"\n       {hint}"))

    print(f"{CFG['customer']} demo kit")
    for tool in ("docker", "grype", "chainctl", "git", "gh"):
        check(f"{tool} on PATH", which(tool), f"install {tool}")
    check("docker daemon running", subprocess.run(["docker", "info"], capture_output=True).returncode == 0,
          "start Docker Desktop")
    check("cpc on PATH (how each base image is built and signed)", which("cpc"),
          "optional: build cpc from chainguard-sandbox/compete-toolkit (internal), then ./kit rescan", required=False)
    # Grype applies Chainguard's public Libraries VEX feed (libraries.cgr.dev/openvex/v1)
    # through its own database, as the chainguard-libraries provider. Without it,
    # remediated builds would be scored as if they were upstream.
    try:
        provs = json.loads(subprocess.run(["grype", "db", "providers", "-o", "json"], capture_output=True,
                                          text=True, timeout=300).stdout or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        provs = []
    cgl = next((p for p in provs if p.get("name") == "chainguard-libraries"), None)
    fresh = False
    if cgl:
        captured = dt.datetime.strptime(cgl["dateCaptured"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
        fresh = dt.datetime.now(dt.timezone.utc) - captured < dt.timedelta(days=3)
    check("grype database has Chainguard's Libraries VEX feed, under 3 days old", fresh,
          "run: grype db update (needs grype 0.100 or newer)")
    check("kit.ini sets chainguard org", CFG["org"], "edit kit.ini")
    orgs = subprocess.run(["chainctl", "iam", "organizations", "list", "-o", "json"], capture_output=True, text=True)
    check(f"chainctl signed in and sees {CFG['org']}", orgs.returncode == 0 and CFG["org"] in orgs.stdout,
          "run: chainctl auth login (with the account that can see the org)")
    ents = subprocess.run(["chainctl", "libraries", "entitlements", "list", "--parent", CFG["org"], "-o", "table"],
                          capture_output=True, text=True)
    check("Libraries entitled for JAVA and PYTHON", re.search(r"\|\s*JAVA\s*\|", ents.stdout) and re.search(r"\|\s*PYTHON\s*\|", ents.stdout),
          "chainctl libraries entitlements create --parent <org> --ecosystems=JAVA (and PYTHON)")
    for product, pat in (("actions", r"^\s*[0-9a-f]{40}\s*\|"), ("skills", r"^\s*[0-9a-f]{40}/[0-9a-f]+")):
        e = subprocess.run(["chainctl", product, "entitlements", "list", "--parent", CFG["org"]],
                           capture_output=True, text=True)
        check(f"{product.capitalize()} entitled", re.search(pat, e.stdout, re.M),
              f"optional: chainctl {product} entitlements create --parent {CFG['org']}", required=False)
    check("gh signed in", subprocess.run(["gh", "auth", "status"], capture_output=True).returncode == 0, "run: gh auth login")
    if CFG["repo"]:
        r = subprocess.run(["gh", "repo", "view", CFG["repo"], "--json", "name"], capture_output=True, text=True)
        check(f"GitHub repo {CFG['repo']} reachable", r.returncode == 0, "create it, or fix [github] repo in kit.ini")
        origin = subprocess.run(["git", "-C", ROOT, "remote", "get-url", "origin"], capture_output=True, text=True).stdout
        check("git origin points at that repo", CFG["repo"] in origin, f"git remote add origin https://github.com/{CFG['repo']}.git")
        try:
            problem = ci_secret_problem(CFG["repo"])
        except RuntimeError as e:
            problem = str(e)
        check(f"Libraries pull tokens for CI set, under {CI_TOKEN_TTL_H} hours old", not problem,
              f"optional, for Run CI with Libraries on: {problem}. Run ./kit ci-secrets", required=False)
    print("\nReady." if ok else "\nFix the items marked !! first.")
    return 0 if ok else 1


def ci_secrets(ttl=f"{CI_TOKEN_TTL_H}h"):
    repo = CFG["repo"]
    print(f"This stores Chainguard Libraries pull tokens for {CFG['org']} as GitHub Actions secrets on {repo}:")
    print("  CHAINGUARD_JAVA_IDENTITY_ID, CHAINGUARD_JAVA_TOKEN, CHAINGUARD_PYTHON_IDENTITY_ID, CHAINGUARD_PYTHON_TOKEN")
    print(f"The tokens expire after {ttl}. Rerun this before each demo, and delete the secrets afterwards.")
    if input("Continue? [y/N] ").strip().lower() != "y":
        print("Nothing changed.")
        return 1
    for eco in ("java", "python"):
        TOKENS.ensure(eco, print, ttl=ttl)
        for k in ("IDENTITY_ID", "TOKEN"):
            name = f"CHAINGUARD_{eco.upper()}_{k}"
            r = subprocess.run(["gh", "secret", "set", name, "--repo", repo], input=TOKENS.env[name],
                               capture_output=True, text=True)
            print(f"  {name}: {'set' if r.returncode == 0 else 'FAILED ' + r.stderr.strip()[:200]}")
    return 0


def warm():
    combos = []
    for c in (False, True):
        for l in (False, True):
            for r in ((False, True) if l else (False,)):
                combos.append({"containers": c, "libraries": l, "remediated": r, "actions": False})
    print(f"Building and scanning {len(combos)} combinations. Later rebuilds reuse the cache.")
    for t in combos:
        job = Job("warm", C.image_variant(t))
        job.log = lambda m, _j=job: print("  " + TOKENS.redact(str(m)).rstrip()[:200]) if str(m).startswith(("$", "ERROR", "payments", "fraud", "composed", "minting")) else None
        print(f"== {C.image_variant(t)}")
        t0 = time.time()
        try:
            rebuild(job, t, run=False)
            print(f"   done in {round(time.time() - t0)}s")
        except Exception as e:
            print(f"   FAILED: {e}")
    return 0


def rescan():
    """Rescan every image the kit has already built, without rebuilding it.

    Use it after the grype database or the scan logic changes: it rewrites each
    saved result's scan, keeps the build time, and skips images that are gone."""
    if not os.path.isdir(RESULTS_DIR):
        print("Nothing built yet. Run ./kit warm first.")
        return 1
    names = sorted(f for f in os.listdir(RESULTS_DIR) if f.endswith(".json") and not f.startswith("ci-"))
    print(f"Rescanning {len(names)} saved builds with the current grype database.")
    for name in names:
        path = os.path.join(RESULTS_DIR, name)
        with open(path) as f:
            res = json.load(f)
        iv = res.get("variant") or name[:-5]
        print(f"== {iv}")
        for svc, x in res.get("services", {}).items():
            tag = f"kit/{svc}:{iv}"
            if subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode != 0:
                print(f"   {svc}: image {tag} is gone, kept the old scan")
                continue
            s = scan_image(tag)
            s["build_s"] = (x.get("scan") or {}).get("build_s")
            x["scan"] = s
            e = s["exploit"]
            print(f"   {svc}: {s['total']} findings, {e['expected']} expected exploits, {e['real']} at 1%+, "
                  f"{e['kev']} KEV, {e['stale_fixes']} critical or high with a fix out over a year")
        res["scanned_at"] = now()
        with open(path, "w") as f:
            json.dump(res, f, indent=1)
    if shutil.which("cpc"):
        refs = [r for name in names for r in runtime_refs(json.load(open(os.path.join(RESULTS_DIR, name))).get("toggles") or {})]
        print(f"Checking how {len(set(refs))} base images are built and signed (cpc).")
        measure_provenance(refs, lambda m: print("   " + m), force=True)
    else:
        print("cpc isn't on PATH, so the base images' provenance wasn't checked (optional).")
    return 0


def up():
    port = CFG["port"]
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.daemon_threads = True
    print(f"{CFG['customer']} demo console")
    print(f"  open: http://127.0.0.1:{port}/#k={KEY}")
    print(f"  settings: {' + '.join(CFG['sources']) or 'defaults (no kit.ini found)'}")
    print("  The key in the URL is new each start; keep it off shared screens' address bars if you like.")
    print("  Ctrl-C stops the console. Demo containers keep running until you press Stop or rerun.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "up"
    fn = {"up": up, "doctor": doctor, "warm": warm, "rescan": rescan, "ci-secrets": ci_secrets}.get(cmd)
    if not fn:
        print(__doc__)
        sys.exit(2)
    sys.exit(fn())
