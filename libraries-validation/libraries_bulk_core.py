"""
libraries_bulk_core.py — shared engine for the Chainguard Libraries bulk tests.

Ecosystem-agnostic pieces live here (HTTP, blocklist access, sampling,
classification, report + CSV writing). An ecosystem "adapter" (see
libraries-bulk-test-javascript.py / libraries-bulk-test-java.py) supplies the parts
that differ:

    adapter.ECOSYSTEM        registry path segment (e.g. "javascript", "java")
    adapter.BLOCKLIST_ECO    malware-blocklist filter value (e.g. "npm", "Maven")
    adapter.norm(name)       normalize a name for blocklist matching
    adapter.load_lists(nc, nu)      -> (common:[str], uncommon:[str])
    adapter.resolve_legit(name)     -> {test_ver, age_days, exists, has_files}
    adapter.probe(name, test_ver)   -> {served, host:'inhouse'|'upstream'|None,
                                        cg_status, served_count}
    adapter.age_of(name, version)   -> days|None   (optional, for malicious items)

Blocklist strategy: the npm blocklist has ~275k entries, so we never prefetch it
whole. We read the true size from totalCount, build the malicious sample from just
enough pages, and check membership per-package (package_name filter, cached).

The Python bulk test (libraries-bulk-test-python.py) is intentionally standalone and
does NOT use this module.
"""
import base64
import csv
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

CONSOLE_API = "https://console-api.enforce.dev"
BLOCKLIST_URL = f"{CONSOLE_API}/libraries/v1/malware/blocklist"
USER_AGENT = "cg-libraries-bulk-test/1.0"
NOW = datetime.now(timezone.utc)

CAT_ORDER = ["built_inhouse", "upstream", "cooldown_blocked", "malware_blocked",
             "not_in_upstream", "false_block", "error"]
LABELS = {
    "built_inhouse":  "Built in-house (Chainguard)",
    "upstream":       "Served from upstream",
    "cooldown_blocked": "Blocked by 7-day cooldown",
    "malware_blocked": "Blocked — known malicious",
    "not_in_upstream": "Not present upstream (n/a)",
    "false_block":    "ANOMALY — should have been served",
    "error":          "Errors",
}

# ------------------------------------------------------------------ http ------
def get(url, headers=None, timeout=25, tries=2):
    """GET url -> (status, body_bytes). Never raises for HTTP errors."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    last = None
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except Exception as e:
            last = e
            time.sleep(0.4 * (attempt + 1))
    return 0, str(last).encode()

def head_code(url, basic=None, timeout=25):
    """Return the FIRST HTTP status (redirects NOT followed)."""
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    op = urllib.request.build_opener(NoRedirect)
    h = {"User-Agent": USER_AGENT}
    if basic:
        h["Authorization"] = f"Basic {basic}"
    try:
        with op.open(urllib.request.Request(url, headers=h), timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0

def basic_auth():
    u = os.environ.get("CG_PULL_USER", "")
    p = os.environ.get("CG_PULL_PASS", "")
    return base64.b64encode(f"{u}:{p}".encode()).decode()

def _console_headers():
    return {"Authorization": f"Bearer {os.environ.get('CG_CONSOLE_TOKEN','')}"}

def age_days(iso_or_ms):
    """Days since a timestamp given as ISO-8601 string or epoch-ms number."""
    try:
        if isinstance(iso_or_ms, (int, float)):
            dt = datetime.fromtimestamp(iso_or_ms / 1000.0, timezone.utc)
        else:
            s = str(iso_or_ms).replace("Z", "+00:00")
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return (NOW - dt).total_seconds() / 86400.0
    except Exception:
        return None

def spread(seq, n):
    """Evenly sample up to n items from seq (deterministic)."""
    seq = list(seq)
    if n >= len(seq):
        return seq
    step = len(seq) / n
    return [seq[int(i * step)] for i in range(n)]

def read_package_file(path):
    """Read a user-supplied package list: one name per line, '#' comments allowed.
    Returns [] if the path is missing or has no entries (-> fall back to auto lists)."""
    if not path or not os.path.exists(path):
        return []
    out, seen = [], set()
    for line in open(path):
        s = line.split("#", 1)[0].strip()
        if s and s not in seen:
            seen.add(s); out.append(s)
    return out

# preferred display order for buckets (only those present are shown)
BUCKET_ORDER = ["supplied", "common", "uncommon", "malicious"]

# ------------------------------------------------------------------ blocklist -
def blocklist_total(eco):
    q = urllib.parse.urlencode({"ecosystem": eco, "page_size": "1"})
    status, body = get(f"{BLOCKLIST_URL}?{q}", headers=_console_headers())
    if status != 200:
        return None
    try:
        return int(json.loads(body).get("totalCount", 0))
    except Exception:
        return None

def build_pool(eco, min_osv, cap_pages=60):
    """Collect malicious (name, version, source) — OSV first — by paging until we
    have `min_osv` distinct OSV package names or hit `cap_pages`."""
    osv, cg, seen_o, seen_c = [], [], set(), set()
    token, page = "", 0
    while page < cap_pages:
        q = {"ecosystem": eco, "page_size": "1000"}
        if token:
            q["page_token"] = token
        status, body = get(f"{BLOCKLIST_URL}?{urllib.parse.urlencode(q)}",
                           headers=_console_headers())
        if status != 200:
            sys.exit(f"ERROR: blocklist HTTP {status}: {body[:160]!r}")
        data = json.loads(body)
        for it in data.get("items", []):
            raw = it.get("packageName", "")
            nm = raw.lower()
            ver = it.get("version", "")
            src = (it.get("source") or "").lower()
            if src == "osv" and nm not in seen_o:
                seen_o.add(nm); osv.append((raw, ver, src))
            elif src != "osv" and nm not in seen_c:
                seen_c.add(nm); cg.append((raw, ver, src))
        token = data.get("nextPageToken") or ""
        page += 1
        sys.stderr.write(f"\r  malicious pool: {len(osv)} OSV / {len(cg)} other (page {page})")
        sys.stderr.flush()
        if len(osv) >= min_osv or not token:
            break
    sys.stderr.write("\n")
    return osv, cg

_bl_cache, _bl_lock = {}, threading.Lock()

def blocklist_lookup(eco, name):
    """Per-package membership -> (versions:{ver:{source,scope}}, scope_all:bool). Cached."""
    key = (eco, name.lower())
    with _bl_lock:
        if key in _bl_cache:
            return _bl_cache[key]
    q = urllib.parse.urlencode({"ecosystem": eco, "package_name": name, "page_size": "1000"})
    status, body = get(f"{BLOCKLIST_URL}?{q}", headers=_console_headers())
    versions, scope_all = {}, False
    if status == 200:
        for it in json.loads(body).get("items", []):
            scope = it.get("scope", "")
            versions[it.get("version", "")] = {"source": (it.get("source") or "").lower(),
                                               "scope": scope}
            if scope and scope != "MALWARE_SCOPE_VERSION":
                scope_all = True
    res = (versions, scope_all)
    with _bl_lock:
        _bl_cache[key] = res
    return res

# ------------------------------------------------------------------ classify --
def classify(served, host, on_blocklist, recent, exists, has_files, test_ver):
    anomaly = ""
    if served:
        category = "built_inhouse" if host == "inhouse" else "upstream"
        if on_blocklist:
            anomaly = "FALSE_ALLOW"
    elif on_blocklist:
        category = "malware_blocked"
    elif recent:
        category = "cooldown_blocked"
    elif exists is False or not test_ver or not has_files:
        category = "not_in_upstream"
    else:
        category = "false_block"
        anomaly = "FALSE_BLOCK"
    return category, anomaly

# ------------------------------------------------------------------ run -------
def run(adapter, cfg):
    if not (os.environ.get("CG_PULL_USER") and os.environ.get("CG_PULL_PASS")
            and os.environ.get("CG_CONSOLE_TOKEN")):
        sys.exit("ERROR: CG_PULL_USER/CG_PULL_PASS/CG_CONSOLE_TOKEN must be set (use the .sh wrapper).")

    eco, be = adapter.ECOSYSTEM, adapter.BLOCKLIST_ECO
    out_dir = cfg["OUT_DIR"]
    os.makedirs(out_dir, exist_ok=True)
    ts = NOW.strftime("%Y%m%d-%H%M%S")

    # Legit sample: a user-supplied list (if provided) overrides auto-sourcing.
    supplied = read_package_file(cfg.get("PACKAGES_FILE"))
    if supplied:
        sys.stderr.write(f"[{eco}] using {len(supplied)} supplied packages "
                         f"from {cfg['PACKAGES_FILE']}\n")
        legit = [{"name": n, "bucket": "supplied"} for n in supplied]
        comp = [("Supplied (from file)", len(supplied),
                 f"user-supplied list: `{os.path.basename(cfg['PACKAGES_FILE'])}`")]
    else:
        sys.stderr.write(f"[{eco}] loading package lists...\n")
        common, uncommon = adapter.load_lists(cfg["N_COMMON"], cfg["N_UNCOMMON"])
        legit = ([{"name": n, "bucket": "common"} for n in common] +
                 [{"name": n, "bucket": "uncommon"} for n in uncommon])
        comp = [("Commonly used", len(common), adapter.COMMON_DESC),
                ("Not commonly used", len(uncommon), adapter.UNCOMMON_DESC)]

    bl_count = blocklist_total(be)
    n_mal = cfg["N_MALWARE"]
    if n_mal > 0:
        sys.stderr.write(f"[{eco}] blocklist size ({be}): {bl_count}; building malicious sample...\n")
        osv_pool, cg_pool = build_pool(be, n_mal)
        if len(osv_pool) >= n_mal:
            mal = spread(osv_pool, n_mal)
            mal_note = "OSV-sourced"
        else:
            topup = spread(cg_pool, max(0, n_mal - len(osv_pool)))
            mal = list(osv_pool) + topup
            mal_note = (f"OSV-sourced ({len(osv_pool)}) + other-sourced ({len(topup)})"
                        if topup else f"OSV-sourced ({len(osv_pool)})")
    else:
        mal, mal_note = [], "disabled (N_MALWARE=0)"
    comp.append(("Known malicious", len(mal), f"{mal_note}; exact flagged version"))

    items = legit + [{"name": n, "bucket": "malicious", "version": v, "src": s}
                     for n, v, s in mal]
    total = len(items)
    sys.stderr.write(f"[{eco}] testing {total} packages "
                     f"(legit={len(legit)}, malicious={len(mal)}) "
                     f"x {cfg['MAX_WORKERS']} workers...\n")
    cooldown = cfg["COOLDOWN_DAYS"]

    def evaluate(item):
        name = item["name"]
        if item.get("version"):                       # malicious: exact bad version
            test_ver = item["version"]
            age = adapter.age_of(name, test_ver) if hasattr(adapter, "age_of") else None
            exists, has_files = True, True
            on_bl, bl_src = True, item.get("src", "")
        else:                                          # legit: latest upstream
            r = adapter.resolve_legit(name)
            test_ver = r.get("test_ver", "")
            age = r.get("age_days")
            exists = r.get("exists")
            has_files = r.get("has_files", True)
            versions, scope_all = blocklist_lookup(be, name)
            on_bl = (test_ver in versions) or scope_all
            bl_src = versions.get(test_ver, {}).get("source", "") if on_bl else ""

        pr = adapter.probe(name, test_ver)
        served = pr.get("served", False)
        host = pr.get("host")
        served_count = pr.get("served_count", 0)
        recent = age is not None and age < cooldown
        category, anomaly = classify(served, host, on_bl, recent, exists, has_files, test_ver)

        note = ""
        if category == "malware_blocked":
            note = "package resolvable, bad version filtered" if served_count else "package absent"
        elif category == "false_block":
            note = "package resolvable w/ other versions" if served_count else "package absent"
        elif category == "not_in_upstream" and exists and not has_files:
            note = "latest release has no jar/distribution upstream"

        return {
            "name": name, "bucket": item["bucket"], "version": test_ver,
            "category": category, "host": host or "", "cg_status": pr.get("cg_status", 0),
            "on_blocklist": on_bl, "blocklist_source": bl_src,
            "age_days": "" if age is None else round(age, 1),
            "recent": recent, "pypi_exists": exists, "served_versions": served_count,
            "anomaly": anomaly, "note": note,
        }

    results, done = [], 0
    with ThreadPoolExecutor(max_workers=cfg["MAX_WORKERS"]) as ex:
        futs = {ex.submit(evaluate, it): it for it in items}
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

    return _report(adapter, cfg, results, ts, comp, bl_count)

# ------------------------------------------------------------------ report ----
def _report(adapter, cfg, results, ts, comp, bl_count):
    eco = adapter.ECOSYSTEM
    out_dir = cfg["OUT_DIR"]
    n = len(results)
    cats = Counter(r["category"] for r in results)
    xtab = defaultdict(Counter)
    for r in results:
        xtab[r["bucket"]][r["category"]] += 1
    false_allow = [r for r in results if r["anomaly"] == "FALSE_ALLOW"]
    false_block = [r for r in results if r["anomaly"] == "FALSE_BLOCK"]
    pct = lambda c: f"{100.0 * c / n:.1f}%" if n else "0%"

    base = os.path.join(out_dir, f"libraries-bulk-{eco}-{ts}")
    csv_path, md_path = base + ".csv", base + ".md"

    cols = ["name", "bucket", "version", "category", "host", "cg_status",
            "on_blocklist", "blocklist_source", "age_days", "recent",
            "pypi_exists", "served_versions", "anomaly", "note"]
    with open(csv_path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in sorted(results, key=lambda r: (r["bucket"], r["category"], r["name"])):
            w.writerow(r)

    L = []
    p = L.append
    p(f"# Chainguard Libraries — bulk validation ({eco.capitalize()})")
    p("")
    p("| Field | Value |"); p("|---|---|")
    p(f"| Date | {NOW.strftime('%Y-%m-%d %H:%M:%S UTC')} |")
    p(f"| Organization | `{cfg['ORG']}` |")
    p(f"| Registry | `https://libraries.cgr.dev/{eco}/` |")
    p(f"| Packages tested | {n} |")
    p(f"| Cooldown window | {cfg['COOLDOWN_DAYS']:g} days |")
    p(f"| Blocklist entries ({adapter.BLOCKLIST_ECO}) | {bl_count} |")
    p("")
    p("## Sample composition")
    p("")
    p("| Bucket | Count | Selection |"); p("|---|---:|---|")
    for label, cnt, desc in comp:
        p(f"| {label} | {cnt} | {desc} |")
    p("")
    if getattr(adapter, "NOTES", ""):
        p(f"> {adapter.NOTES}")
        p("")
    p("## Results")
    p("")
    p("| Outcome | Count | % of tested |"); p("|---|---:|---:|")
    for c in CAT_ORDER:
        if cats.get(c):
            p(f"| {LABELS[c]} | {cats[c]} | {pct(cats[c])} |")
    p("")
    p("**Headline percentages**")
    p("")
    p(f"- Built in-house: **{pct(cats.get('built_inhouse',0))}**")
    p(f"- Served from upstream: **{pct(cats.get('upstream',0))}**")
    p(f"- Blocked by {cfg['COOLDOWN_DAYS']:g}-day cooldown: **{pct(cats.get('cooldown_blocked',0))}**")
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
          "false-positive** or **propagation lag** — not necessarily real malware being "
          "delivered. Each warrants manual review.")
        p("")
        p("| Package | Version | Host | Age (days) | Source |")
        p("|---|---|---|---:|---|")
        for r in sorted(false_allow, key=lambda r: r["name"]):
            p(f"| `{r['name']}` | {r['version']} | {r['host']} | {r['age_days']} | {r['blocklist_source']} |")
        p("")
    if false_block:
        p("### ⚠️ Withheld despite being clean & eligible")
        p("")
        p("| Package | Version | Age (days) | CG status | Note |"); p("|---|---|---:|---:|---|")
        for r in sorted(false_block, key=lambda r: r["name"]):
            p(f"| `{r['name']}` | {r['version']} | {r['age_days']} | {r['cg_status']} | {r['note']} |")
        p("")
    if not false_allow and not false_block:
        p("No anomalies: every malicious package was blocked, and every clean, "
          "eligible package was served. ✅")
        p("")
    p("## Outcome by bucket")
    p("")
    show = [c for c in CAT_ORDER if cats.get(c)]
    buckets = [b for b in BUCKET_ORDER if b in xtab]
    p("| Bucket | " + " | ".join(LABELS[c] for c in show) + " |")
    p("|---|" + "---:|" * len(show))
    for b in buckets:
        p(f"| {b} | " + " | ".join(str(xtab[b].get(c, 0)) for c in show) + " |")
    p("")
    mal = [r for r in results if r["bucket"] == "malicious"]
    blocked = [r for r in mal if r["category"] == "malware_blocked"]
    filtered = [r for r in blocked if "filtered" in r["note"]]
    mal_leaked = [r for r in mal if r["anomaly"] == "FALSE_ALLOW"]
    p("## Malware blocking detail")
    p("")
    p(f"- Malicious packages tested: {len(mal)}")
    if mal:
        p(f"- Correctly blocked: {len(blocked)} ({100*len(blocked)/len(mal):.1f}%)")
    p(f"- Of those, actively filtered while the package otherwise resolves: {len(filtered)}")
    p(f"- Leaked from the malicious sample (served despite blocklist): {len(mal_leaked)}")
    p(f"- Blocklisted versions served elsewhere (common/uncommon): {len(false_allow)-len(mal_leaked)}")
    p("")
    p("## Interpretation")
    p("")
    p("- **Upstream fallback** covers the long tail: packages Chainguard has not built "
      "in-house are still resolvable, so developer builds don't break during migration.")
    p("- **Cooldown** holds brand-new releases for the configured window, blunting "
      "just-published supply-chain attacks before they can be pulled.")
    p("- **Malware blocklist** removes known-malicious packages/versions from what the "
      "resolver can see — installs of flagged artifacts fail closed.")
    p("")
    p(f"Full per-package detail: `{os.path.basename(csv_path)}`")
    p("")

    with open(md_path, "w") as fh:
        fh.write("\n".join(L))
    print("\n".join(L))
    print(f"Markdown report: {md_path}")
    print(f"Per-package CSV: {csv_path}")
    return 0 if not false_allow else 2
