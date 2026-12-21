#!/usr/bin/env python3
"""
libraries-bulk-test-python.py

Bulk validation of Chainguard Libraries (PYTHON) across a large, mixed sample of
packages. For each package it determines how the registry responded and buckets
the outcome, then reports counts + percentages and flags anomalies.

Outcomes:
  built_inhouse    served, tested version has a Chainguard-built artifact  (/python/)
  upstream         served, tested version only from the upstream mirror    (/python-upstream/)
  cooldown_blocked not served, version published < COOLDOWN_DAYS ago (held by cooldown)
  malware_blocked  not served, version is on the malware blocklist
  not_in_upstream  not served, and the version does not exist on PyPI (nothing to serve)
  false_block      ANOMALY: legit, >cooldown-old, on PyPI, not malware, but NOT served
  <served + on blocklist>  ANOMALY: false_allow (known malware was served)

Auth + config come from environment (set by the .sh wrapper):
  CG_PULL_USER, CG_PULL_PASS   registry pull-token identity + secret
  CG_CONSOLE_TOKEN             bearer token for console-api (malware blocklist)
  ORG                          parent org/project (metadata only)
  N_COMMON, N_UNCOMMON, N_MALWARE, COOLDOWN_DAYS, MAX_WORKERS, OUT_DIR  (optional)
"""
import base64
import csv
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

# ------------------------------------------------------------------ config ----
REGISTRY      = "libraries.cgr.dev"
ECOSYSTEM     = "python"
CONSOLE_API   = "https://console-api.enforce.dev"
BLOCKLIST_ECO = "pypi"
TOP_PYPI_URL  = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
USER_AGENT    = "cg-libraries-bulk-test/1.0"

ORG           = os.environ.get("ORG", "fakecorp.meme")
N_COMMON      = int(os.environ.get("N_COMMON", "400"))
N_UNCOMMON    = int(os.environ.get("N_UNCOMMON", "400"))
N_MALWARE     = int(os.environ.get("N_MALWARE", "200"))
COOLDOWN_DAYS = float(os.environ.get("COOLDOWN_DAYS", "7"))
MAX_WORKERS   = int(os.environ.get("MAX_WORKERS", "16"))
OUT_DIR       = os.environ.get("OUT_DIR",
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports"))
# Optional user-supplied list (one PyPI package per line, '#' comments allowed).
# If it has entries, it replaces the common/uncommon buckets. Override with PACKAGES_FILE.
PACKAGES_FILE = os.environ.get("PACKAGES_FILE",
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "packages-python.txt"))

PULL_USER    = os.environ.get("CG_PULL_USER", "")
PULL_PASS    = os.environ.get("CG_PULL_PASS", "")
CONSOLE_TOK  = os.environ.get("CG_CONSOLE_TOKEN", "")
if not (PULL_USER and PULL_PASS and CONSOLE_TOK):
    sys.exit("ERROR: CG_PULL_USER/CG_PULL_PASS/CG_CONSOLE_TOKEN must be set (run via the .sh wrapper).")

NOW = datetime.now(timezone.utc)
_BASIC = base64.b64encode(f"{PULL_USER}:{PULL_PASS}".encode()).decode()

# ------------------------------------------------------------------ http ------
def _get(url, headers=None, timeout=25, tries=2):
    """GET url -> (status, body_bytes). Never raises for HTTP errors."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    last = None
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except Exception as e:  # timeout / conn reset -> retry
            last = e
            time.sleep(0.4 * (attempt + 1))
    return 0, str(last).encode()

def cg_index(pkg):
    return _get(f"https://{REGISTRY}/{ECOSYSTEM}/simple/{urllib.parse.quote(pkg)}/",
                headers={"Authorization": f"Basic {_BASIC}"})

def pypi_json(pkg):
    return _get(f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/json")

# ------------------------------------------------------------------ helpers ---
def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()

# version is a clean path segment: /<host>/simple/<pkg>/<version>/<file>
_HREF = re.compile(
    r'href="https://libraries\.cgr\.dev/(python-upstream|python)/simple/[^/"]+/([^/"]+)/[^/"#]+')

def parse_index(html):
    """html -> {version: 'inhouse'|'upstream'} (inhouse wins if a version has both)."""
    versions = {}
    for kind, ver in _HREF.findall(html.decode("utf-8", "replace")):
        host = "inhouse" if kind == "python" else "upstream"
        if versions.get(ver) != "inhouse":
            versions[ver] = host
    return versions

def parse_upload_age_days(pj, version):
    """Days since the earliest file upload for `version`; None if unknown."""
    try:
        files = pj.get("releases", {}).get(version) or pj.get("urls") or []
        stamps = []
        for f in files:
            ts = f.get("upload_time_iso_8601") or f.get("upload_time")
            if not ts:
                continue
            ts = ts.replace("Z", "+00:00")
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            stamps.append(dt)
        if not stamps:
            return None
        return (NOW - min(stamps)).total_seconds() / 86400.0
    except Exception:
        return None

# ------------------------------------------------------------------ data prep -
BUCKET_ORDER = ["supplied", "common", "uncommon", "malicious"]

def read_package_file(path):
    """Read a user-supplied list: one package per line, '#' comments allowed.
    Returns [] if missing/empty (-> fall back to the auto top-PyPI list)."""
    if not path or not os.path.exists(path):
        return []
    out, seen = [], set()
    for line in open(path):
        s = line.split("#", 1)[0].strip()
        if s and s not in seen:
            seen.add(s); out.append(s)
    return out

def load_top_pypi():
    cache = os.path.join(OUT_DIR, ".top-pypi.json")
    if os.path.exists(cache):
        with open(cache) as fh:
            return json.load(fh)
    status, body = _get(TOP_PYPI_URL)
    if status != 200:
        sys.exit(f"ERROR: could not fetch top-pypi list (HTTP {status})")
    rows = [r["project"] for r in json.loads(body)["rows"]]
    with open(cache, "w") as fh:
        json.dump(rows, fh)
    return rows

def load_blocklist():
    """Full PyPI blocklist -> (exact_set, allpkg_set, osv_list, cg_list, meta)."""
    exact = set()                 # (norm_name, version)
    allpkg = set()                # norm_name blocked at package scope
    meta = {}                     # (norm_name, version) -> {source, scope}
    osv_names, cg_names = [], []  # ordered, for sampling
    seen_osv, seen_cg = set(), set()
    token, page = "", 0
    while True:
        q = {"ecosystem": BLOCKLIST_ECO, "page_size": "1000"}
        if token:
            q["page_token"] = token
        status, body = _get(f"{CONSOLE_API}/libraries/v1/malware/blocklist?" +
                             urllib.parse.urlencode(q),
                             headers={"Authorization": f"Bearer {CONSOLE_TOK}"})
        if status != 200:
            sys.exit(f"ERROR: blocklist HTTP {status}: {body[:200]!r}")
        data = json.loads(body)
        for it in data.get("items", []):
            nm = normalize(it.get("packageName", ""))
            ver = it.get("version", "")
            src = (it.get("source") or "").lower()
            scope = it.get("scope", "")
            exact.add((nm, ver))
            meta[(nm, ver)] = {"source": src, "scope": scope}
            if scope and scope != "MALWARE_SCOPE_VERSION":
                allpkg.add(nm)
            if src == "osv" and nm not in seen_osv:
                seen_osv.add(nm); osv_names.append((it.get("packageName"), ver))
            elif src == "chainguard" and nm not in seen_cg:
                seen_cg.add(nm); cg_names.append((it.get("packageName"), ver))
        token = data.get("nextPageToken") or ""
        page += 1
        sys.stderr.write(f"\r  blocklist pages fetched: {page} (entries: {len(exact)})")
        sys.stderr.flush()
        if not token:
            break
    sys.stderr.write("\n")
    return exact, allpkg, osv_names, cg_names, meta

def spread(seq, n):
    """Evenly sample up to n items from seq (deterministic)."""
    if n >= len(seq):
        return list(seq)
    step = len(seq) / n
    return [seq[int(i * step)] for i in range(n)]

# ------------------------------------------------------------------ classify --
def evaluate(item, bl_exact, bl_allpkg, bl_meta):
    """item = {name, bucket, version(optional)} -> result dict."""
    name = item["name"]
    nm = normalize(name)
    bucket = item["bucket"]
    status, body = cg_index(name)
    served = parse_index(body) if status == 200 else {}

    # Determine the version under test.
    pypi_exists = None
    has_files = True                            # does test_ver have installable files on PyPI?
    if item.get("version"):                    # malicious bucket: exact bad version
        test_ver = item["version"]
        age = None
        s2, pb = pypi_json(name)
        if s2 == 200:
            pypi_exists = True
            try:
                age = parse_upload_age_days(json.loads(pb), test_ver)
            except Exception:
                pass
        elif s2 == 404:
            pypi_exists = False
    else:                                       # legit bucket: latest on PyPI
        s2, pb = pypi_json(name)
        if s2 == 200:
            pypi_exists = True
            pj = json.loads(pb)
            test_ver = pj.get("info", {}).get("version", "")
            # PyPI may report a "latest" that is an empty release (no distributions);
            # there is nothing for the registry to serve in that case.
            has_files = bool(pj.get("urls"))
            age = parse_upload_age_days(pj, test_ver)
        else:
            pypi_exists = (s2 != 404 and None) or False
            test_ver, age = "", None

    on_blocklist = (nm, test_ver) in bl_exact or nm in bl_allpkg
    bmeta = bl_meta.get((nm, test_ver), {})
    recent = age is not None and age < COOLDOWN_DAYS
    host = served.get(test_ver) if test_ver else None
    is_served = host is not None

    anomaly = ""
    if is_served:
        category = "built_inhouse" if host == "inhouse" else "upstream"
        if on_blocklist:
            anomaly = "FALSE_ALLOW"      # known malware was served
    elif on_blocklist:
        category = "malware_blocked"
    elif recent:
        category = "cooldown_blocked"
    elif pypi_exists is False or not test_ver or not has_files:
        category = "not_in_upstream"      # nothing installable exists upstream to serve
    else:
        category = "false_block"          # exists upstream, old, clean, yet not served
        anomaly = "FALSE_BLOCK"

    note = ""
    if category == "malware_blocked":
        note = "package resolvable, bad version filtered" if served else "package absent"
    elif category == "false_block":
        note = "package index served w/ other versions" if served else "package index 404"
    elif category == "not_in_upstream" and pypi_exists and not has_files:
        note = "latest release has no distributions on PyPI"

    return {
        "name": name, "bucket": bucket, "version": test_ver,
        "category": category, "host": host or "", "cg_status": status,
        "on_blocklist": on_blocklist, "blocklist_source": bmeta.get("source", ""),
        "age_days": "" if age is None else round(age, 1),
        "recent": recent, "pypi_exists": pypi_exists,
        "served_versions": len(served), "anomaly": anomaly, "note": note,
    }

# ------------------------------------------------------------------ main ------
def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    ts = NOW.strftime("%Y%m%d-%H%M%S")

    # ---- build the sample ------------------------------------------------
    # A user-supplied list (packages-python.txt / $PACKAGES_FILE) overrides the
    # auto-sourced common/uncommon buckets when it has entries.
    supplied = read_package_file(PACKAGES_FILE)
    if supplied:
        sys.stderr.write(f"Using {len(supplied)} supplied packages from {PACKAGES_FILE}\n")
        legit = [{"name": n, "bucket": "supplied"} for n in supplied]
        comp = [("Supplied (from file)", len(supplied),
                 f"user-supplied list: `{os.path.basename(PACKAGES_FILE)}`")]
    else:
        sys.stderr.write("Loading top-PyPI list...\n")
        top = load_top_pypi()
        common = top[:N_COMMON]
        tail = top[max(N_COMMON, len(top) // 2):]   # deep long tail (least-downloaded)
        uncommon = spread(tail, N_UNCOMMON)
        legit = ([{"name": n, "bucket": "common"} for n in common] +
                 [{"name": n, "bucket": "uncommon"} for n in uncommon])
        comp = [("Commonly used", len(common), f"top {len(common)} PyPI packages by downloads"),
                ("Not commonly used", len(uncommon), "evenly sampled from the long tail")]

    sys.stderr.write(f"Fetching malware blocklist ({BLOCKLIST_ECO})...\n")
    bl_exact, bl_allpkg, osv_pool, cg_pool, bl_meta = load_blocklist()

    # Prefer OSV-sourced malicious packages; top up with Chainguard-sourced if needed.
    if N_MALWARE <= 0:
        malicious, mal_note = [], "disabled (N_MALWARE=0)"
    elif len(osv_pool) >= N_MALWARE:
        malicious = spread(osv_pool, N_MALWARE)
        mal_note = "OSV-sourced"
    else:
        topup = spread(cg_pool, N_MALWARE - len(osv_pool))
        malicious = list(osv_pool) + topup
        mal_note = f"OSV-sourced ({len(osv_pool)}) + Chainguard-sourced ({len(topup)})"
    comp.append(("Known malicious", len(malicious), f"{mal_note}; exact flagged version"))

    items = legit + [{"name": n, "bucket": "malicious", "version": v} for n, v in malicious]
    total = len(items)
    sys.stderr.write(f"Testing {total} packages (legit={len(legit)}, "
                     f"malicious={len(malicious)}) with {MAX_WORKERS} workers...\n")

    # ---- run -------------------------------------------------------------
    results = []
    done = 0
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futs = {ex.submit(evaluate, it, bl_exact, bl_allpkg, bl_meta): it for it in items}
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception as e:
                it = futs[fut]
                results.append({"name": it["name"], "bucket": it["bucket"],
                                "version": it.get("version", ""), "category": "error",
                                "host": "", "cg_status": 0, "on_blocklist": False,
                                "blocklist_source": "", "age_days": "", "recent": False,
                                "pypi_exists": None, "served_versions": 0,
                                "anomaly": "", "note": str(e)[:80]})
            done += 1
            if done % 25 == 0 or done == total:
                sys.stderr.write(f"\r  evaluated {done}/{total}")
                sys.stderr.flush()
    sys.stderr.write("\n")

    # ---- aggregate -------------------------------------------------------
    cat_order = ["built_inhouse", "upstream", "cooldown_blocked", "malware_blocked",
                 "not_in_upstream", "false_block", "error"]
    cats = Counter(r["category"] for r in results)
    xtab = defaultdict(Counter)          # bucket -> category counts
    for r in results:
        xtab[r["bucket"]][r["category"]] += 1
    false_allow = [r for r in results if r["anomaly"] == "FALSE_ALLOW"]
    false_block = [r for r in results if r["anomaly"] == "FALSE_BLOCK"]
    n = len(results)
    pct = lambda c: f"{100.0 * c / n:.1f}%" if n else "0%"

    labels = {
        "built_inhouse":  "Built in-house (Chainguard)",
        "upstream":       "Served from upstream",
        "cooldown_blocked": "Blocked by 7-day cooldown",
        "malware_blocked": "Blocked — known malicious",
        "not_in_upstream": "Not present upstream (n/a)",
        "false_block":    "ANOMALY — should have been served",
        "error":          "Errors",
    }

    # ---- CSV -------------------------------------------------------------
    csv_path = os.path.join(OUT_DIR, f"libraries-bulk-python-{ts}.csv")
    cols = ["name", "bucket", "version", "category", "host", "cg_status",
            "on_blocklist", "blocklist_source", "age_days", "recent",
            "pypi_exists", "served_versions", "anomaly", "note"]
    with open(csv_path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in sorted(results, key=lambda r: (r["bucket"], r["category"], r["name"])):
            w.writerow(r)

    # ---- Markdown --------------------------------------------------------
    md_path = os.path.join(OUT_DIR, f"libraries-bulk-python-{ts}.md")
    L = []
    def p(s=""): L.append(s)

    p("# Chainguard Libraries — bulk validation (Python)")
    p("")
    p("| Field | Value |"); p("|---|---|")
    p(f"| Date | {NOW.strftime('%Y-%m-%d %H:%M:%S UTC')} |")
    p(f"| Organization | `{ORG}` |")
    p(f"| Registry | `https://{REGISTRY}/{ECOSYSTEM}/` |")
    p(f"| Packages tested | {n} |")
    p(f"| Cooldown window | {COOLDOWN_DAYS:g} days |")
    p(f"| Blocklist entries (PyPI) | {len(bl_exact)} |")
    p("")
    p("## Sample composition")
    p("")
    p("| Bucket | Count | Selection |"); p("|---|---:|---|")
    for label, cnt, desc in comp:
        p(f"| {label} | {cnt} | {desc} |")
    p("")
    p("## Results")
    p("")
    p("| Outcome | Count | % of tested |"); p("|---|---:|---:|")
    for c in cat_order:
        if cats.get(c):
            p(f"| {labels[c]} | {cats[c]} | {pct(cats[c])} |")
    p("")
    p("**Headline percentages**")
    p("")
    p(f"- Built in-house: **{pct(cats.get('built_inhouse',0))}**")
    p(f"- Served from upstream: **{pct(cats.get('upstream',0))}**")
    p(f"- Blocked by 7-day cooldown: **{pct(cats.get('cooldown_blocked',0))}**")
    p(f"- Blocked as known malicious: **{pct(cats.get('malware_blocked',0))}**")
    p(f"- Served overall (in-house + upstream): "
      f"**{pct(cats.get('built_inhouse',0)+cats.get('upstream',0))}**")
    p("")

    p("## Correctness — anomalies")
    p("")
    p("Two things should never happen: a blocklisted version being served, or a clean, "
      "eligible package being withheld. Both are enumerated below.")
    p("")
    p(f"- **Served despite a blocklist entry** (expected 0): **{len(false_allow)}**")
    p(f"- **Withheld despite being clean & eligible** (expected 0): **{len(false_block)}**")
    p("")
    if false_allow:
        p("### ⚠️ Served despite a blocklist entry")
        p("")
        p("These versions are on the malware blocklist yet were served by the registry. "
          "For well-known legitimate packages this typically indicates a **blocklist "
          "false-positive** or **propagation lag** between the blocklist and the registry "
          "filter — not necessarily real malware being delivered. Each warrants manual review.")
        p("")
        p("| Package | Version | Host | Age (days) | Source |")
        p("|---|---|---|---:|---|")
        for r in sorted(false_allow, key=lambda r: r["name"]):
            p(f"| `{r['name']}` | {r['version']} | {r['host']} | {r['age_days']} | {r['blocklist_source']} |")
        p("")
    if false_block:
        p("### ⚠️ Withheld despite being clean & eligible")
        p("")
        p("| Package | Version | Age (days) | CG index | Note |"); p("|---|---|---:|---:|---|")
        for r in sorted(false_block, key=lambda r: r["name"]):
            p(f"| `{r['name']}` | {r['version']} | {r['age_days']} | {r['cg_status']} | {r['note']} |")
        p("")
    if not false_allow and not false_block:
        p("No anomalies: every malicious package was blocked, and every clean, "
          "eligible package was served. ✅")
        p("")

    p("## Outcome by bucket")
    p("")
    show = [c for c in cat_order if cats.get(c)]
    buckets = [b for b in BUCKET_ORDER if b in xtab]
    p("| Bucket | " + " | ".join(labels[c] for c in show) + " |")
    p("|---|" + "---:|" * len(show))
    for b in buckets:
        row = xtab[b]
        p(f"| {b} | " + " | ".join(str(row.get(c, 0)) for c in show) + " |")
    p("")

    # malware effectiveness detail
    mal = [r for r in results if r["bucket"] == "malicious"]
    blocked = [r for r in mal if r["category"] == "malware_blocked"]
    filtered = [r for r in blocked if "filtered" in r["note"]]
    mal_leaked = [r for r in mal if r["anomaly"] == "FALSE_ALLOW"]
    p("## Malware blocking detail")
    p("")
    p(f"- Malicious packages tested (OSV-flagged): {len(mal)}")
    p(f"- Correctly blocked: {len(blocked)} "
      f"({(100*len(blocked)/len(mal)):.1f}%)" if mal else "- Correctly blocked: 0")
    p(f"- Of those, actively filtered while the package otherwise resolves: {len(filtered)}")
    p(f"- Leaked from the malicious sample (served despite blocklist): {len(mal_leaked)}")
    p(f"- Blocklisted versions served elsewhere (common/uncommon buckets): "
      f"{len(false_allow) - len(mal_leaked)} — see anomalies above")
    p("")
    p("## Interpretation")
    p("")
    p("- **Upstream fallback** covers the long tail: packages Chainguard has not built "
      "in-house are still resolvable, so developer builds don't break during migration.")
    p("- **Cooldown** holds brand-new releases for the configured window, blunting "
      "just-published supply-chain attacks before they can be pulled.")
    p("- **Malware blocklist** removes known-malicious packages/versions from what the "
      "resolver can see — `pip install` of flagged artifacts fails closed.")
    p("")
    p(f"Full per-package detail: `{os.path.basename(csv_path)}`")
    p("")

    with open(md_path, "w") as fh:
        fh.write("\n".join(L))

    # ---- console summary -------------------------------------------------
    print("\n".join(L))
    print(f"Markdown report: {md_path}")
    print(f"Per-package CSV: {csv_path}")
    return 0 if not false_allow else 2

if __name__ == "__main__":
    sys.exit(main())
