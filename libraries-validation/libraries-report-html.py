#!/usr/bin/env python3
"""
libraries-report-html.py — render a bulk-test run as a self-contained HTML report.

Reads a per-package CSV produced by libraries-bulk-test-python.py (and, when
present, the sibling .md for header metadata) and writes a styled, dependency-free
.html next to it. Safe to share with a prospect as a single file.

Usage:
  python3 libraries-report-html.py [path/to/libraries-bulk-python-*.csv]
  # with no argument, the newest CSV in ./reports/ is used.
"""
import csv
import glob
import html
import os
import re
import sys
from collections import Counter, defaultdict

REPORTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")

CAT_ORDER = ["built_inhouse", "upstream", "cooldown_blocked", "malware_blocked",
             "not_in_upstream", "false_block", "error"]
LABELS = {
    "built_inhouse":  "Built in-house",
    "upstream":       "Served from upstream",
    "cooldown_blocked": "Blocked by 7-day cooldown",
    "malware_blocked": "Blocked — known malicious",
    "not_in_upstream": "Not present upstream",
    "false_block":    "Anomaly — should have served",
    "error":          "Errors",
}
# CSS class per category (drives badge colors)
CAT_CLASS = {
    "built_inhouse": "ok", "upstream": "info", "cooldown_blocked": "warn",
    "malware_blocked": "block", "not_in_upstream": "muted",
    "false_block": "bad", "error": "muted",
}

def find_csv(arg):
    if arg:
        return arg if arg.endswith(".csv") else arg.rsplit(".", 1)[0] + ".csv"
    cands = sorted(glob.glob(os.path.join(REPORTS, "libraries-bulk-python-*.csv")))
    if not cands:
        sys.exit("No CSV found in reports/. Pass a path explicitly.")
    return cands[-1]

def load_meta(md_path):
    """Parse the '| key | value |' table at the top of the sibling markdown."""
    meta = {}
    if not os.path.exists(md_path):
        return meta
    with open(md_path) as fh:
        for line in fh:
            m = re.match(r"\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*$", line)
            if m and m.group(1) not in ("Field", "---", "Bucket", "Outcome"):
                meta[m.group(1)] = m.group(2).replace("`", "")
    return meta

def pct(c, n):
    return f"{100.0 * c / n:.1f}%" if n else "0%"

def main():
    csv_path = find_csv(sys.argv[1] if len(sys.argv) > 1 else None)
    md_path = csv_path[:-4] + ".md"
    meta = load_meta(md_path)

    with open(csv_path, newline="") as fh:
        rows = list(csv.DictReader(fh))
    n = len(rows)
    if not n:
        sys.exit(f"{csv_path} has no rows.")

    cats = Counter(r["category"] for r in rows)
    xtab = defaultdict(Counter)
    for r in rows:
        xtab[r["bucket"]][r["category"]] += 1
    false_allow = [r for r in rows if r["anomaly"] == "FALSE_ALLOW"]
    false_block = [r for r in rows if r["anomaly"] == "FALSE_BLOCK"]

    mal = [r for r in rows if r["bucket"] == "malicious"]
    blocked = [r for r in mal if r["category"] == "malware_blocked"]
    filtered = [r for r in blocked if "filtered" in r.get("note", "")]
    mal_leaked = [r for r in mal if r["anomaly"] == "FALSE_ALLOW"]

    inhouse = cats.get("built_inhouse", 0)
    upstream = cats.get("upstream", 0)
    cooldown = cats.get("cooldown_blocked", 0)
    malware = cats.get("malware_blocked", 0)

    e = html.escape
    title = f"Chainguard Libraries — bulk validation ({meta.get('Registry','python')})"

    # ---- headline cards --------------------------------------------------
    cards = [
        ("Built in-house", pct(inhouse, n), inhouse, "ok"),
        ("Served from upstream", pct(upstream, n), upstream, "info"),
        ("7-day cooldown", pct(cooldown, n), cooldown, "warn"),
        ("Known malicious blocked", pct(malware, n), malware, "block"),
    ]
    cards_html = "".join(
        f'<div class="card {cls}"><div class="big">{v}</div>'
        f'<div class="lbl">{e(lbl)}</div><div class="sub">{cnt} pkgs</div></div>'
        for lbl, v, cnt, cls in cards)

    served = inhouse + upstream
    served_pct = pct(served, n)

    # ---- results bar -----------------------------------------------------
    seg = []
    for c in CAT_ORDER:
        if cats.get(c):
            w = 100.0 * cats[c] / n
            seg.append(f'<span class="seg {CAT_CLASS[c]}" style="width:{w:.2f}%" '
                       f'title="{e(LABELS[c])}: {cats[c]} ({pct(cats[c],n)})"></span>')
    bar_html = "".join(seg)
    legend = "".join(
        f'<span class="lg"><i class="dot {CAT_CLASS[c]}"></i>{e(LABELS[c])} '
        f'— {cats[c]} ({pct(cats[c],n)})</span>'
        for c in CAT_ORDER if cats.get(c))

    # ---- results table ---------------------------------------------------
    res_rows = "".join(
        f'<tr><td><span class="badge {CAT_CLASS[c]}">{e(LABELS[c])}</span></td>'
        f'<td class="num">{cats[c]}</td><td class="num">{pct(cats[c],n)}</td></tr>'
        for c in CAT_ORDER if cats.get(c))

    # ---- cross-tab -------------------------------------------------------
    show = [c for c in CAT_ORDER if cats.get(c)]
    head = "".join(f"<th>{e(LABELS[c])}</th>" for c in show)
    xrows = ""
    for b in [x for x in ("supplied", "common", "uncommon", "malicious") if x in xtab]:
        cells = "".join(f'<td class="num">{xtab[b].get(c,0)}</td>' for c in show)
        xrows += f"<tr><td><b>{b}</b></td>{cells}</tr>"

    # ---- anomalies -------------------------------------------------------
    anom = ""
    if false_allow:
        ar = "".join(
            f"<tr><td><code>{e(r['name'])}</code></td><td>{e(r['version'])}</td>"
            f"<td>{e(r['host'])}</td><td class='num'>{e(r['age_days'])}</td>"
            f"<td>{e(r['blocklist_source'])}</td></tr>"
            for r in sorted(false_allow, key=lambda r: r["name"]))
        anom += f"""
        <h3 class="flag">⚠ Served despite a blocklist entry ({len(false_allow)})</h3>
        <p class="note">These versions are on the malware blocklist yet were served.
        For well-known legitimate packages this usually indicates a
        <b>blocklist false-positive</b> or <b>propagation lag</b> between the blocklist and
        the registry filter — not necessarily real malware being delivered. Each warrants
        manual review.</p>
        <table><thead><tr><th>Package</th><th>Version</th><th>Host</th>
        <th>Age (days)</th><th>Source</th></tr></thead><tbody>{ar}</tbody></table>"""
    if false_block:
        br = "".join(
            f"<tr><td><code>{e(r['name'])}</code></td><td>{e(r['version'])}</td>"
            f"<td class='num'>{e(r['age_days'])}</td><td class='num'>{e(r['cg_status'])}</td>"
            f"<td>{e(r.get('note',''))}</td></tr>"
            for r in sorted(false_block, key=lambda r: r["name"]))
        anom += f"""
        <h3 class="flag">⚠ Withheld despite being clean &amp; eligible ({len(false_block)})</h3>
        <table><thead><tr><th>Package</th><th>Version</th><th>Age (days)</th>
        <th>CG index</th><th>Note</th></tr></thead><tbody>{br}</tbody></table>"""
    if not false_allow and not false_block:
        anom = ('<p class="good">✓ No anomalies: every malicious package was blocked, '
                'and every clean, eligible package was served.</p>')

    # ---- full per-package table -----------------------------------------
    detail_cols = ["name", "bucket", "version", "category", "host", "cg_status",
                   "on_blocklist", "blocklist_source", "age_days", "note"]
    body = []
    for r in sorted(rows, key=lambda r: (r["bucket"], r["category"], r["name"])):
        c = r["category"]
        tds = []
        for col in detail_cols:
            val = r.get(col, "")
            if col == "name":
                tds.append(f"<td><code>{e(val)}</code></td>")
            elif col == "category":
                tds.append(f'<td><span class="badge {CAT_CLASS.get(c,"muted")}">'
                           f'{e(LABELS.get(c,c))}</span></td>')
            elif col in ("cg_status", "age_days"):
                tds.append(f'<td class="num">{e(val)}</td>')
            else:
                tds.append(f"<td>{e(val)}</td>")
        anom_attr = r["anomaly"].lower()
        body.append(f'<tr class="{anom_attr}">' + "".join(tds) + "</tr>")
    detail_head = "".join(f"<th>{e(col.replace('_',' '))}</th>" for col in detail_cols)
    detail_rows = "".join(body)

    meta_rows = "".join(f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in meta.items())

    out = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title>
<style>
:root{{--bg:#0f1720;--card:#fff;--ink:#1a2330;--mut:#64748b;--line:#e2e8f0;
--ok:#16a34a;--info:#2563eb;--warn:#d97706;--block:#7c3aed;--bad:#dc2626;--muted:#94a3b8;}}
*{{box-sizing:border-box}}
body{{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
color:var(--ink);background:#f1f5f9}}
header{{background:linear-gradient(135deg,#0f1720,#1e293b);color:#fff;padding:34px 40px}}
header h1{{margin:0 0 4px;font-size:24px;font-weight:700}}
header .meta{{color:#94a3b8;font-size:13px}}
main{{max-width:1180px;margin:0 auto;padding:28px 40px 80px}}
section{{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:22px 26px;margin:20px 0;box-shadow:0 1px 2px rgba(0,0,0,.04)}}
h2{{margin:0 0 16px;font-size:18px}}h3{{font-size:15px;margin:20px 0 8px}}
.cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}}
.card{{border:1px solid var(--line);border-radius:12px;padding:18px;border-left:5px solid var(--muted)}}
.card.ok{{border-left-color:var(--ok)}}.card.info{{border-left-color:var(--info)}}
.card.warn{{border-left-color:var(--warn)}}.card.block{{border-left-color:var(--block)}}
.card .big{{font-size:30px;font-weight:800;letter-spacing:-.5px}}
.card .lbl{{font-weight:600;margin-top:2px}}.card .sub{{color:var(--mut);font-size:12px}}
.bar{{display:flex;height:26px;border-radius:7px;overflow:hidden;margin:6px 0 14px;border:1px solid var(--line)}}
.seg{{display:block;height:100%}}
.seg.ok{{background:var(--ok)}}.seg.info{{background:var(--info)}}.seg.warn{{background:var(--warn)}}
.seg.block{{background:var(--block)}}.seg.muted{{background:var(--muted)}}.seg.bad{{background:var(--bad)}}
.legend{{display:flex;flex-wrap:wrap;gap:14px;font-size:12.5px;color:var(--mut)}}
.dot{{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:middle}}
.dot.ok{{background:var(--ok)}}.dot.info{{background:var(--info)}}.dot.warn{{background:var(--warn)}}
.dot.block{{background:var(--block)}}.dot.muted{{background:var(--muted)}}.dot.bad{{background:var(--bad)}}
table{{border-collapse:collapse;width:100%;font-size:13.5px}}
th,td{{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line)}}
th{{color:var(--mut);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}}
td.num,th.num{{text-align:right;font-variant-numeric:tabular-nums}}
code{{background:#f1f5f9;padding:1px 5px;border-radius:4px;font-size:12.5px}}
.badge{{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:600;color:#fff}}
.badge.ok{{background:var(--ok)}}.badge.info{{background:var(--info)}}.badge.warn{{background:var(--warn)}}
.badge.block{{background:var(--block)}}.badge.muted{{background:var(--muted)}}.badge.bad{{background:var(--bad)}}
.kv th{{width:190px;text-transform:none;color:var(--ink);font-weight:600}}
.flag{{color:var(--bad)}}.note{{color:var(--mut);font-size:13px}}
.good{{color:var(--ok);font-weight:600}}
tr.false_allow{{background:#fef2f2}}tr.false_block{{background:#fffbeb}}
.controls{{margin:2px 0 12px}}
.controls input{{padding:8px 12px;border:1px solid var(--line);border-radius:8px;width:280px;font-size:14px}}
.scroll{{max-height:620px;overflow:auto;border:1px solid var(--line);border-radius:10px}}
.scroll thead th{{position:sticky;top:0;background:#f8fafc;cursor:pointer}}
.scroll thead th:hover{{color:var(--ink)}}
footer{{color:var(--mut);font-size:12px;text-align:center;padding:20px}}
</style></head><body>
<header>
  <h1>{e(title)}</h1>
  <div class="meta">Generated from <code>{e(os.path.basename(csv_path))}</code>
   · {n} packages tested</div>
</header>
<main>

<section>
  <h2>Headline</h2>
  <div class="cards">{cards_html}</div>
  <p style="margin:16px 0 4px"><b>Served overall (in-house + upstream): {served_pct}</b></p>
  <div class="bar">{bar_html}</div>
  <div class="legend">{legend}</div>
</section>

<section>
  <h2>Run details</h2>
  <table class="kv">{meta_rows}</table>
</section>

<section>
  <h2>Results by outcome</h2>
  <table><thead><tr><th>Outcome</th><th class="num">Count</th><th class="num">% of tested</th></tr></thead>
  <tbody>{res_rows}</tbody></table>
</section>

<section>
  <h2>Outcome by bucket</h2>
  <table><thead><tr><th>Bucket</th>{head}</tr></thead><tbody>{xrows}</tbody></table>
</section>

<section>
  <h2>Correctness — anomalies</h2>
  <p class="note">Two things should never happen: a blocklisted version being served,
  or a clean, eligible package being withheld.</p>
  {anom}
</section>

<section>
  <h2>Malware blocking detail</h2>
  <table class="kv">
   <tr><th>Malicious packages tested</th><td>{len(mal)}</td></tr>
   <tr><th>Correctly blocked</th><td>{len(blocked)} ({pct(len(blocked),len(mal))})</td></tr>
   <tr><th>Actively filtered (package still resolves)</th><td>{len(filtered)}</td></tr>
   <tr><th>Leaked from malicious sample</th><td>{len(mal_leaked)}</td></tr>
   <tr><th>Blocklisted served elsewhere</th><td>{len(false_allow)-len(mal_leaked)}</td></tr>
  </table>
</section>

<section>
  <h2>Per-package detail</h2>
  <div class="controls">
    <input id="q" type="search" placeholder="Filter (package, bucket, outcome…)"
      oninput="filt()">
    <span id="count" class="note"></span>
  </div>
  <div class="scroll">
  <table id="detail"><thead><tr>{detail_head}</tr></thead>
  <tbody>{detail_rows}</tbody></table>
  </div>
</section>

</main>
<footer>Chainguard Libraries validation · self-contained report · share as a single file</footer>
<script>
const tb=document.querySelector('#detail tbody');
const all=[...tb.rows];
const cnt=document.getElementById('count');
function show(v){{cnt.textContent=v+' / '+all.length+' rows';}}
function filt(){{const q=document.getElementById('q').value.toLowerCase();let s=0;
 for(const r of all){{const hit=r.textContent.toLowerCase().includes(q);r.style.display=hit?'':'none';if(hit)s++;}}
 show(s);}}
show(all.length);
// click-to-sort
document.querySelectorAll('#detail thead th').forEach((th,i)=>{{th.onclick=()=>{{
 const rows=[...tb.rows];const asc=th.dataset.asc!=='1';th.dataset.asc=asc?'1':'0';
 rows.sort((a,b)=>{{const x=a.cells[i].innerText,y=b.cells[i].innerText;
  const nx=parseFloat(x),ny=parseFloat(y);
  const c=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y);return asc?c:-c;}});
 rows.forEach(r=>tb.appendChild(r));}};}});
</script>
</body></html>"""

    out_path = csv_path[:-4] + ".html"
    with open(out_path, "w") as fh:
        fh.write(out)
    print(f"HTML report: {out_path}")

if __name__ == "__main__":
    main()
