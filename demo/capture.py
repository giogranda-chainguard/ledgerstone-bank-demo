#!/usr/bin/env python3
"""Capture real before/after evidence for the Ledgerstone demo console.

Everything in demo/results.json comes from a tool run on this machine:
  containers  docker pull + grype on each before/after image pair
  actions     the `uses:` lines on main vs the after branch, plus the
              HARDENING.md report Chainguard publishes for each hardened action
  libraries   the newest CSV from the Libraries validation scripts, in libraries-validation/reports
  skills      the skills checked into each branch

Usage (from the repo root):
  python3 demo/capture.py                      # base images, actions, skills
  BUILD_APPS=1 python3 demo/capture.py         # also build and scan app images
  LIBRARIES_CSV=path/to.csv python3 demo/capture.py

BUILD_APPS=1 builds the `after` images too, which needs Chainguard Libraries
credentials: export ORG, then `source demo/pull-tokens.sh` first.
Stdlib only. Needs docker, grype and gh on PATH. With chainctl signed in, the package
rows also say whether Chainguard Libraries builds each fix version. With cpc
(container-provenance-check) on PATH, the kit also measures how each base image is
built and signed; without it, the console leaves those rows out.
"""
import csv, datetime as dt, glob, json, os, re, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "demo", "results.json")
OS_TYPES = {"deb", "apk", "rpm", "linux-kernel", "binary"}
SEV = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]

BASE_PAIRS = [
    {"id": "python", "role": "fraud-scoring runtime", "before": "python:3.12", "after": "cgr.dev/chainguard/python:latest"},
    {"id": "jre", "role": "payments-api runtime", "before": "eclipse-temurin:21-jre", "after": "cgr.dev/chainguard/jre:latest"},
    {"id": "maven", "role": "payments-api build stage", "before": "maven:3.9-eclipse-temurin-21", "after": "cgr.dev/chainguard/maven:latest-dev"},
]


def run(cmd, check=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {r.stderr.strip()[:400]}")
    return r


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def scan(image, pull=True):
    if pull:
        log(f"  pulling {image}")
        run(["docker", "pull", "-q", image])
    log(f"  scanning {image}")
    data = json.loads(run(["grype", f"docker:{image}", "-o", "json", "-q"]).stdout)
    insp = json.loads(run(["docker", "image", "inspect", image]).stdout)[0]
    added = app_layers(image, insp["RootFS"]["Layers"])
    parts = {p: {"counts": {s: 0 for s in SEV}, "vulns": {}} for p in PARTS}
    counts = {s: 0 for s in SEV}
    ids = set()
    fixable = 0
    layers, top = {}, []
    vulns = {}  # one entry per CVE, so a GHSA and its CVE alias count once
    for m in data.get("matches", []):
        v = m["vulnerability"]
        key = (v["id"], m["artifact"]["name"], m["artifact"]["version"])
        if key in ids:
            continue
        ids.add(key)
        sev = v.get("severity") if v.get("severity") in counts else "Unknown"
        counts[sev] += 1
        layer = "os" if m["artifact"].get("type") in OS_TYPES else "language"
        layers.setdefault(layer, {s: 0 for s in SEV})[sev] += 1
        part = part_of(m, added)
        parts[part]["counts"][sev] += 1
        ex = exploit_signals(m)
        if sev in ("Critical", "High"):
            a = m["artifact"]
            pk = parts[part].setdefault("pkgs", {}).setdefault((a["name"], a["version"]), {
                "pkg": a["name"], "ver": a["version"], "purl": a.get("purl") or "", "n": 0, "fixes": [], "ids": []})
            pk["n"] += 1
            fix = first_fix(a["version"], (v.get("fix") or {}).get("versions") or [])
            pk["fixes"].append(fix)
            pk["ids"].append({"id": v["id"], "cve": ex["cve"], "sev": sev, "fix": fix,
                              "epss": ex["epss"], "kev": bool(ex["kev"])})
        if sev in ("Critical", "High") and len(top) < 400:
            top.append({"id": v["id"], "sev": sev, "pkg": m["artifact"]["name"], "ver": m["artifact"]["version"],
                        "layer": layer, "fix": v.get("fix", {}).get("state") == "fixed",
                        "epss": ex["epss"], "kev": bool(ex["kev"])})
        if v.get("fix", {}).get("state") == "fixed":
            fixable += 1
        entry = {**ex, "sev": sev, "pkg": m["artifact"]["name"], "ver": m["artifact"]["version"],
                 "layer": layer, "part": part, "fixed_in": (v.get("fix") or {}).get("versions") or [],
                 "fix_age_days": fix_age_days(v.get("fix") or {}),
                 "summary": first_sentence(v.get("description") or "")}
        for d in (vulns, parts[part]["vulns"]):
            cur = d.get(ex["cve"])
            if cur is None or ex["risk"] > cur["risk"]:
                d[ex["cve"]] = entry
    shell = run(["docker", "run", "--rm", "--entrypoint", "/bin/sh", image, "-c", "true"], check=False).returncode == 0
    digest = (insp.get("RepoDigests") or [""])[0].split("@")[-1]
    return {
        "image": image,
        "digest": digest,
        "size_mb": round(insp["Size"] / 1e6, 1),
        "total": sum(counts.values()),
        "by_severity": counts,
        "fixable": fixable,
        "has_shell": shell,
        "by_layer": layers,
        "critical_high": sorted(top, key=lambda x: (x["sev"] != "Critical", x["pkg"]))[:12],
        "exploit": exploit_summary(vulns),
        # The same findings split by where they came from: the FROM image, or what the
        # Dockerfile added on top (the application's Maven or pip dependencies).
        "split": "layers" if added is not None else "package type",
        "parts": {p: {"total": sum(x["counts"].values()), "by_severity": x["counts"],
                      "critical_high": x["counts"]["Critical"] + x["counts"]["High"],
                      "packages": package_summary(x.get("pkgs", {})),
                      "exploit": exploit_summary(x["vulns"])} for p, x in parts.items()},
        "scanner": scanner(data),
    }


def vkey(s):
    """A version as a tuple of numbers, for ordering: 10.1.55 -> (10, 1, 55)."""
    return tuple(int(x) for x in re.findall(r"\d+", s)[:4])


def upstream(ver):
    """The upstream version a Chainguard build is of: 10.1.55-0.cgr.2 -> 10.1.55."""
    return re.split(r"[-+]\d*\.?cgr", ver)[0]


def first_fix(ver, versions):
    """The first upstream version after this one that fixes a CVE, on the same major.minor
    line when there is one (Tomcat 10.1.55 -> 10.1.56, not 11.0.2). None if no fix exists."""
    cur = vkey(upstream(ver))
    later = [v for v in versions if vkey(v) > cur]
    same = [v for v in later if vkey(v)[:2] == cur[:2]]
    pool = same or later
    return min(pool, key=vkey) if pool else None


def package_summary(pkgs):
    """Critical and high findings per package, most first: how many, how many have no fix
    upstream yet, the upstream version that clears the rest (the latest first-fix), and
    whether Chainguard Libraries builds that version (None when chainctl can't say)."""
    out = []
    for p in pkgs.values():
        fixed = [f for f in p["fixes"] if f]
        clear = max(fixed, key=vkey) if fixed else None
        built = chainguard_builds(p["purl"]) if clear else None
        out.append({"pkg": p["pkg"], "ver": p["ver"], "purl": p["purl"], "n": p["n"],
                    "no_fix": len(p["fixes"]) - len(fixed), "clear_at": clear,
                    "clear_at_on_chainguard": None if built is None else clear in built,
                    "cves": by_cve(p["ids"])})
    return sorted(out, key=lambda x: (-x["n"], x["pkg"]))


def by_cve(ids):
    """A package's critical and high findings, one entry per CVE. grype can list a CVE and its
    GHSA alias as two findings, and both count in the package's n: n here is how many findings
    the CVE accounts for, and aliases names its other IDs. Known exploited first, then critical,
    then by EPSS."""
    out = {}
    for i in ids:
        c = out.setdefault(i["cve"], {"cve": i["cve"], "n": 0, "aliases": [], "sev": "High",
                                      "fix": None, "epss": 0, "kev": False})
        c["n"] += 1
        if i["id"] != i["cve"] and i["id"] not in c["aliases"]:
            c["aliases"].append(i["id"])
        if i["sev"] == "Critical":
            c["sev"] = "Critical"
        c["fix"] = c["fix"] or i["fix"]
        c["epss"] = max(c["epss"], i["epss"])
        c["kev"] = c["kev"] or i["kev"]
    return sorted(out.values(), key=lambda c: (not c["kev"], c["sev"] != "Critical", -c["epss"], c["cve"]))


_BUILDS = {}


def chainguard_builds(purl):
    """The versions of a package Chainguard Libraries builds from source (not its remediated
    builds), from chainctl. None when chainctl isn't installed, isn't signed in, or doesn't
    know the package. pkg:maven/g/a@v -> maven:g:a, pkg:pypi/n@v -> pypi:n."""
    m = re.match(r"pkg:(maven|pypi)/([^@?#]+)", purl or "")
    if not m:
        return None
    name = f"{m.group(1)}:{m.group(2).replace('/', ':')}"
    if name not in _BUILDS:
        try:
            r = run(["chainctl", "libraries", "packages", "versions", name, "-o", "json"], check=False, timeout=90)
            items = json.loads(r.stdout).get("items") if r.returncode == 0 else None
        except (OSError, ValueError, subprocess.TimeoutExpired):
            items = None
        _BUILDS[name] = None if items is None else {
            i["version"] for i in items if i.get("sourceType") == "SOURCE_TYPE_INTERNAL"}
    return _BUILDS[name]


PARTS = ["base", "deps"]
LAYER_STEPS = {"WORKDIR", "COPY", "ADD", "RUN"}  # Dockerfile steps that write a layer


def app_layers(image, layers):
    """Diff IDs of the layers the Dockerfile's final stage added on top of its FROM image.

    The kit's Dockerfiles all start their final stage with `WORKDIR /app`, so the image
    history, newest first, is walked back to that step, counting the steps that write a
    layer. Returns None when there is no such step (a plain pulled image)."""
    r = run(["docker", "image", "history", "--no-trunc", "--format", "{{.CreatedBy}}", image], check=False)
    n = 0
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.split(" ", 1)[0] in LAYER_STEPS:
            n += 1
        if line.startswith("WORKDIR /app"):
            return set(layers[-n:]) if 0 < n < len(layers) else None
    return None


def part_of(m, added):
    """'deps' if the package sits in a layer the build added, else 'base'.
    Without layer data, fall back to package type: language packages count as dependencies."""
    a = m["artifact"]
    if added is None:
        return "base" if a.get("type") in OS_TYPES else "deps"
    locs = a.get("locations") or []
    loc = next((l for l in locs if (l.get("annotations") or {}).get("evidence") == "primary"), locs[0] if locs else {})
    return "deps" if loc.get("layerID") in added else "base"


SCANNER_SOURCES = [  # the grype data sources worth naming, in the order the console lists them
    ("nvd", "NVD"), ("github", "GitHub advisories"), ("debian", "Debian security tracker"),
    ("chainguard", "Chainguard OS advisories"), ("chainguard-libraries", "Chainguard Libraries VEX feed"),
    ("epss", "EPSS (FIRST)"), ("kev", "KEV (CISA)"),
]


def scanner(data):
    """What did this scan: grype's version, its database, and when each source was captured."""
    d = data.get("descriptor") or {}
    db = d.get("db") or {}
    st = db.get("status") or {}
    prov = db.get("providers") or {}
    return {"tool": d.get("name", "grype"), "version": d.get("version"), "scanned": d.get("timestamp"),
            "db_built": st.get("built"), "db_schema": st.get("schemaVersion"),
            "sources": [{"id": k, "name": n, "captured": (prov.get(k) or {}).get("captured")}
                        for k, n in SCANNER_SOURCES if k in prov],
            "source_count": len(prov)}


LIKELY_EPSS = 0.10  # EPSS: modelled chance of exploitation in the next 30 days
REAL_EPSS = 0.01    # a real chance: about the top fifth of all scored CVEs
STALE_DAYS = 365    # a fix that has been out this long and still isn't in the build
TOP_N = 25          # CVEs kept per image for the console's list, highest risk first


def fix_age_days(fix):
    """Days since grype first saw a fix for this finding, or None if there is no fix."""
    dates = [a.get("date") for a in fix.get("available") or [] if a.get("date")]
    if fix.get("state") != "fixed" or not dates:
        return None
    return (dt.date.today() - dt.date.fromisoformat(min(dates)[:10])).days


def exploit_signals(m):
    """KEV, EPSS and Grype's risk score for one match, keyed to its CVE."""
    v = m["vulnerability"]
    cve = v["id"] if v["id"].startswith("CVE-") else next(
        (r["id"] for r in m.get("relatedVulnerabilities") or [] if r.get("id", "").startswith("CVE-")), v["id"])
    epss = max((e.get("epss") or 0 for e in v.get("epss") or []), default=0)
    pct = max((e.get("percentile") or 0 for e in v.get("epss") or []), default=0)
    k = (v.get("knownExploited") or [None])[0]
    kev = {"added": k.get("dateAdded"), "due": k.get("dueDate"),
           "ransomware": k.get("knownRansomwareCampaignUse")} if k else None
    score, version = cvss(m, cve)
    return {"cve": cve, "epss": round(epss, 5), "percentile": round(pct, 5), "kev": kev,
            "risk": round(v.get("risk") or 0, 2), "cvss": score, "cvss_version": version,
            # The record grype matched on: NVD for a CVE, GitHub's advisory for a GHSA
            "advisory": v.get("dataSource") or ""}


CVSS_PREFERENCE = ["3.1", "3.0", "4.0", "2.0"]  # the version NVD and GitHub headline


def cvss(m, cve):
    """The CVSS base score for this CVE, from the match or its CVE record: (score, version).

    NVD's own (Primary) score comes first, so the number matches the NVD page the
    console links to; then other sources, preferring CVSS 3.x, then the highest."""
    recs = [m["vulnerability"]] + [r for r in m.get("relatedVulnerabilities") or [] if r.get("id") == cve]
    found = []
    for r in recs:
        for c in r.get("cvss") or []:
            s = (c.get("metrics") or {}).get("baseScore")
            if s is not None:
                ver = str(c.get("version"))
                rank = CVSS_PREFERENCE.index(ver) if ver in CVSS_PREFERENCE else len(CVSS_PREFERENCE)
                found.append((c.get("type") != "Primary", rank, -s, s, ver))
    if not found:
        return None, None
    best = min(found)
    return best[3], best[4]


def first_sentence(text, limit=260):
    s = re.split(r"(?<=[.!?])\s", " ".join(text.split()), maxsplit=1)[0]
    return s if len(s) <= limit else s[:limit].rsplit(" ", 1)[0] + "…"


def exploit_summary(vulns):
    """Count by exploit evidence rather than score: KEV, then EPSS >= 10%, then the rest."""
    vs = sorted(vulns.values(), key=lambda x: -x["risk"])
    kev = [x for x in vs if x["kev"]]
    likely = [x for x in vs if not x["kev"] and x["epss"] >= LIKELY_EPSS]
    stale = [x["fix_age_days"] for x in vs if x["sev"] in ("Critical", "High") and (x.get("fix_age_days") or 0) > STALE_DAYS]
    return {
        "unique": len(vs),
        "kev": len(kev),
        "likely": len(likely),
        "likely_threshold": LIKELY_EPSS,
        "max_epss": max((x["epss"] for x in vs), default=0),
        # The sum of EPSS over unique CVEs: how many of them to expect to see exploited
        # somewhere in the next 30 days. An estimate (it treats CVEs as independent).
        "expected": round(sum(x["epss"] for x in vs), 2),
        "real": sum(x["epss"] >= REAL_EPSS for x in vs),
        "real_threshold": REAL_EPSS,
        # Critical and high CVEs whose fix has been out over a year, and the oldest.
        "stale_fixes": len(stale),
        "stale_days": STALE_DAYS,
        "oldest_fix_days": max(stale, default=0),
        # KEV entries of any severity first (a distro can rate an exploited CVE "negligible"), then by risk
        "top": (kev + [x for x in vs if not x["kev"]])[:TOP_N],
        "ids": sorted(vulns),
    }


RUNTIME_NAME = re.compile(r"^(python\d[\d.]*|java|node|ruby|php)$")


def os_release(image):
    """ID and VERSION_CODENAME from the image's os-release, or {} for an image without cat."""
    r = run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "cat", image, "/etc/os-release"], check=False)
    out = {}
    for line in r.stdout.splitlines():
        k, _, v = line.partition("=")
        if k in ("ID", "VERSION_CODENAME", "PRETTY_NAME"):
            out[k] = v.strip().strip('"')
    return out


def runtime_outside(image, app_content, osr):
    """The language runtime, if it was installed outside the package manager.

    Candidates: what cpc found in /usr/local/bin and /opt/*/bin, and JAVA_HOME when the
    image puts it under /usr/local or /opt (cpc misses /opt/java/openjdk/bin). On a dpkg
    image each candidate is checked with `dpkg -S`: only files no package owns are kept."""
    paths = [p for p in (app_content or []) if p.startswith(("/usr/local/bin/", "/opt/"))
             and RUNTIME_NAME.match(p.rsplit("/", 1)[-1])]
    insp = run(["docker", "image", "inspect", image], check=False)
    env = dict(e.split("=", 1) for e in (json.loads(insp.stdout or "[{}]")[0].get("Config") or {}).get("Env") or [] if "=" in e)
    jh = env.get("JAVA_HOME", "")
    if jh.startswith(("/usr/local/", "/opt/")):
        paths.append(jh.rstrip("/") + "/bin/java")
    if osr.get("ID") in ("debian", "ubuntu"):
        paths = [p for p in paths if run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "dpkg",
                                          image, "-S", p], check=False).returncode != 0]
    return sorted(set(paths))


def provenance(image):
    """How a base image is built and signed, measured with cpc (container-provenance-check).

    Returns None when cpc isn't installed: the console then leaves these rows out. cpc reads
    the image from the registry: signatures and Rekor entries, attestations, the SBOM, and
    each installed package against its distribution's signed index."""
    cpc = shutil.which("cpc")
    if not cpc:
        return None
    log(f"  provenance of {image}")
    osr = os_release(image)
    args = [cpc, image]
    if osr.get("ID") == "debian" and osr.get("VERSION_CODENAME"):
        args.append(osr["VERSION_CODENAME"])  # older cpc compares every dpkg image with trixie
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "cpc.json")
        try:
            r = run(args + ["--no-cmvp", "--json", path], check=False, timeout=1800)
        except subprocess.TimeoutExpired:
            return {"image": image, "error": "cpc timed out after 30 minutes"}
        if r.returncode != 0 or not os.path.exists(path):
            return {"image": image, "error": (r.stderr or r.stdout).strip()[-300:]}
        with open(path) as f:
            j = json.load(f)
    preds = j.get("attestation_predicates") or []
    ubuntu = osr.get("ID") == "ubuntu" or "Ubuntu" in (j.get("base") or "")
    # cpc builds that read Ubuntu's own archive name those indexes "ubuntu:<suite> <component>";
    # older builds check every dpkg image against Debian's, which says nothing about an Ubuntu image.
    indexes = j.get("deb_indexes_loaded") or []
    ubuntu_archive = bool(indexes) and all(i.startswith("ubuntu:") for i in indexes)
    if j.get("format") == "apk":
        traced = {"kind": "signed index", "verified": j.get("repo_verified", 0), "content": j.get("apk_content_verified", 0),
                  "total": j.get("packages", 0)}
    elif j.get("format") == "dpkg" and indexes and ubuntu == ubuntu_archive:
        traced = {"kind": "distro", "distro": "Ubuntu" if ubuntu else "Debian",
                  "verified": j.get("deb_verified", 0), "total": j.get("packages", 0),
                  "behind": j.get("deb_superseded", 0) + j.get("deb_drift_older", 0), "differ": j.get("deb_mismatch", 0),
                  "suite": indexes[0]}
    else:
        traced = {"kind": "unchecked", "total": j.get("packages", 0),
                  "why": "this cpc checks Debian’s archive, not Ubuntu’s" if ubuntu else "no package check for this image"}
    return {
        "image": image, "digest": j.get("digest"), "measured_at": dt.datetime.now().astimezone().isoformat(timespec="minutes"),
        "tool": "cpc", "schema": j.get("schema_version"), "os": j.get("base") or osr.get("PRETTY_NAME"), "arch": j.get("arch"),
        "signed": j.get("signature_verdict"), "signer": j.get("cosign_identity") or "",
        # Anyone can log an entry against a public digest; these aren't the publisher's.
        "others_logged": sum(s.get("count", 0) for s in j.get("rekor_signers") or [] if s.get("at_build") == "no"),
        "slsa": any("slsa.dev/provenance" in p for p in preds), "slsa_builder": j.get("slsa_builder_id") or "",
        "buildkit": j.get("buildkit_attestations", 0),
        # sbom_coverage is a percentage; the count is the installed packages the SBOM doesn't miss.
        "sbom": {"present": bool(j.get("sbom_present")), "packages": j.get("packages", 0),
                 "covered": max(0, j.get("packages", 0) - j.get("sbom_installed_missing", 0)) if j.get("sbom_present") else 0,
                 "coverage_pct": j.get("sbom_coverage", 0), "product_level": bool(j.get("sbom_product_level"))},
        "traced": traced,
        "runtime_outside": runtime_outside(image, j.get("app_content"), osr),
    }


def containers():
    out = []
    for p in BASE_PAIRS:
        log(f"[containers] {p['id']}")
        out.append({**p, "before": scan(p["before"]), "after": scan(p["after"])})
    return out


def worktree(ref):
    d = tempfile.mkdtemp(prefix=f"ls-{ref}-")
    run(["git", "-C", ROOT, "worktree", "add", "--detach", d, ref])
    return d


def drop_worktree(d):
    run(["git", "-C", ROOT, "worktree", "remove", "--force", d], check=False)
    shutil.rmtree(d, ignore_errors=True)


def app_images():
    out = []
    eco = {"payments-api": "JAVA", "fraud-scoring": "PYTHON"}
    for svc in ["payments-api", "fraud-scoring"]:
        row = {"id": svc}
        u, t = f"CHAINGUARD_{eco[svc]}_IDENTITY_ID", f"CHAINGUARD_{eco[svc]}_TOKEN"
        secrets = ["--secret", f"id=cg_user,env={u}", "--secret", f"id=cg_pass,env={t}"] if os.environ.get(u) and os.environ.get(t) else []
        for ref, side in [("main", "before"), ("after", "after")]:
            if side == "after" and not secrets:
                log(f"[apps] skipping {svc}:after (no Libraries credentials)")
                continue
            d = worktree(ref)
            try:
                tag = f"ledgerstone/{svc}:{side}"
                log(f"[apps] building {tag}")
                run(["docker", "build", "-q", "-t", tag, *(secrets if side == "after" else []), os.path.join(d, svc)])
                row[side] = scan(tag, pull=False)
            finally:
                drop_worktree(d)
        out.append(row)
    return out


USES = re.compile(r"^\s*-?\s*uses:\s*([^\s@#]+)@([^\s#]+)", re.M)
FINDING = re.compile(r"^### (\S+) \(severity: (\w+)\)", re.M)


def uses_on(ref):
    text = run(["git", "-C", ROOT, "show", f"{ref}:.github/workflows/ci.yml"]).stdout
    seen = []
    for name, tag in USES.findall(text):
        if (name, tag) not in seen:
            seen.append((name, tag))
    return seen, len(USES.findall(text))


def hardening(repo, tag):
    r = run(["gh", "api", f"repos/chainguard-actions/{repo}/contents/HARDENING.md?ref={tag}", "--jq", ".content"], check=False)
    if r.returncode != 0:
        return None
    import base64
    md = base64.b64decode(r.stdout.strip()).decode("utf-8", "replace")
    fixed = md.split("## Findings Fixed", 1)[-1] if "## Findings Fixed" in md else ""
    fixed = fixed.split("\n## ", 1)[0]
    found = FINDING.findall(fixed)
    return {
        "findings": [{"rule": a, "severity": b} for a, b in found],
        "url": f"https://github.com/chainguard-actions/{repo}/blob/{tag}/HARDENING.md",
    }


def actions():
    before, before_steps = uses_on("main")
    after, after_steps = uses_on("after")
    rows = []
    for (name, tag), (aname, atag) in zip(before, after):
        repo = aname.split("/", 1)[1]
        log(f"[actions] {name}@{tag} -> {aname}@{atag}")
        h = hardening(repo, atag)
        rows.append({"before": f"{name}@{tag}", "after": f"{aname}@{atag}", "owner": name.split("/")[0], **(h or {"findings": [], "url": None})})
    return {"steps_before": before_steps, "steps_after": after_steps, "rows": rows}


def libraries():
    path = os.environ.get("LIBRARIES_CSV")
    if not path:
        cands = sorted(glob.glob(os.path.join(ROOT, "libraries-validation", "reports", "libraries-bulk-*.csv")))
        path = cands[-1] if cands else None
    if not path or not os.path.exists(path):
        return None
    m = re.search(r"libraries-bulk-(\w+)-(\d{8})-(\d{6})", os.path.basename(path))
    eco, day = (m.group(1), m.group(2)) if m else ("unknown", "")
    counts, buckets, blocked = {}, {}, []
    with open(path) as f:
        for r in csv.DictReader(f):
            c = r.get("category", "unknown")
            counts[c] = counts.get(c, 0) + 1
            b = r.get("bucket", "")
            buckets.setdefault(b, {}).setdefault(c, 0)
            buckets[b][c] += 1
            # Examples only from the known-malicious sample and OSV-flagged versions,
            # never a popular package that may be a blocklist false positive.
            if (c == "malware_blocked" and b == "malicious" and r.get("version")
                    and r.get("blocklist_source") == "osv" and len(blocked) < 8):
                blocked.append({"name": r["name"], "version": r["version"], "source": r.get("blocklist_source", "")})
    captured = dt.datetime.strptime(day, "%Y%m%d").date().isoformat() if day else None
    age = (dt.date.today() - dt.date.fromisoformat(captured)).days if captured else None
    return {"file": os.path.basename(path), "ecosystem": eco, "captured": captured, "age_days": age,
            "tested": sum(counts.values()), "outcomes": counts, "by_bucket": buckets, "malware_examples": blocked}


def skills():
    def on(ref):
        r = run(["git", "-C", ROOT, "ls-tree", "-r", "--name-only", ref, ".claude/skills"], check=False)
        return [p for p in r.stdout.split() if p.endswith("SKILL.md")]
    return {"before_local": on("main"), "after_local": on("after")}


DIFF_FILES = ["payments-api/Dockerfile", "fraud-scoring/Dockerfile", "payments-api/settings.xml",
              ".github/workflows/ci.yml", ".chainguard/actions.yaml", ".claude/skills"]


def diffs():
    out = {}
    for f in DIFF_FILES:
        out[f] = run(["git", "-C", ROOT, "diff", "--no-color", "-U1", "main", "after", "--", f]).stdout
    return out


def saved():
    """The results.json this run replaces, or {} if there isn't a readable one."""
    try:
        with open(OUT) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def main():
    os.chdir(ROOT)
    res = {"captured_at": dt.datetime.now().astimezone().isoformat(timespec="minutes"),
           "tools": {"grype": run(["grype", "version"]).stdout.split("Version:")[1].split()[0]}}
    res["containers"] = containers()
    if os.environ.get("BUILD_APPS"):
        res["apps"] = app_images()
    res["actions"] = actions()
    # The bulk-test reports aren't checked in. With none on this machine, keep the saved
    # results rather than blank the Libraries chart.
    res["libraries"] = libraries() or saved().get("libraries")
    res["skills"] = skills()
    res["diffs"] = diffs()
    with open(OUT, "w") as f:
        json.dump(res, f, indent=1)
    with open(OUT[:-2], "w") as f:  # results.js, for file:// and the published console
        f.write("window.RESULTS = " + json.dumps(res) + ";\n")
    log(f"wrote {OUT} and results.js")


if __name__ == "__main__":
    main()
