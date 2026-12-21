# Chainguard Libraries — registry validation

Continuous validation of Chainguard Libraries for **Python (PyPI)**,
**JavaScript (npm)**, and **Java (Maven)**. Designed to run in CI or on a
schedule against production registries. Each run verifies three guarantees:

1. **Upstream fallback** — packages Chainguard hasn't built in-house resolve
   from the upstream mirror. Builds never break during or after migration.
2. **Cooldown enforcement** — brand-new releases are held for a configurable
   window (default 7 days) before they can be pulled, blunting just-published
   supply-chain attacks.
3. **Malware blocklist** — known-malicious packages and versions are blocked
   at pull time. Installs of flagged artifacts fail closed.

Scripts exit `0` when clean and `2` when an anomaly is detected (a blocklisted
version was served, or a clean eligible package was withheld). This makes them
suitable as CI gates — a non-zero exit fails the pipeline.

> **In the Ledgerstone demo kit.** The demo org `fakecorp.meme` is already
> entitled to all three ecosystems, so skip step 2c. Run the scripts from the
> repo root:
>
> ```sh
> ORG=fakecorp.meme ./libraries-validation/libraries-test-python.sh
> ORG=fakecorp.meme ./libraries-validation/libraries-bulk-test-python.sh
> python3 demo/capture.py
> ```
>
> The first is the live Station 2 command. The bulk test is optional: its
> reports go to `libraries-validation/reports/` (not checked in), and
> `demo/capture.py` reads the newest Python report into the console's Libraries chart.
> Without a report, the chart keeps its last saved results.

---

## 1. Prerequisites

| Tool | Used for | Check |
|------|----------|-------|
| [`chainctl`](https://edu.chainguard.dev/chainguard/chainctl/) | auth + tokens | `chainctl version` |
| `curl` | HTTP (targeted validation script) | `curl --version` |
| `jq` | JSON (targeted validation script) | `jq --version` |
| `python3` (3.8+) | bulk tests (stdlib only — no `pip install` needed) | `python3 --version` |
| `bash` | wrappers | already on macOS/Linux |

No browser or extra Python packages are required — the HTML report is generated
by `python3` using only the standard library.

## 2. One-time setup

```sh
# a) Authenticate
chainctl auth login --identity-provider=google

# b) Set your org (scripts default to fakecorp.meme; override for your environment):
export ORG="your-org.example.com"

# c) Ensure your org is entitled to each ecosystem with the fallback policy
#    (only needed once per org; skip ecosystems you don't use):
chainctl libraries entitlements create --parent "$ORG" --ecosystems=PYTHON     --policy=chainguard_and_upstream
chainctl libraries entitlements create --parent "$ORG" --ecosystems=JAVASCRIPT --policy=chainguard_and_upstream
chainctl libraries entitlements create --parent "$ORG" --ecosystems=JAVA       --policy=chainguard_and_upstream
```

The wrappers acquire tokens automatically (`chainctl auth token` for the
blocklist API and `chainctl auth pull-token` for the registry), reusing any
pull-token already in the environment and minting a fresh one otherwise.

## 3. Running

```sh
export ORG="your-org.example.com"

# Bulk validation — one per ecosystem
./libraries-bulk-test-python.sh
./libraries-bulk-test-javascript.sh
./libraries-bulk-test-java.sh

# Targeted Python validation (upstream fallback + malware block — two specific checks)
./libraries-test-python.sh
```

Reports land in `./reports/`. The `.html` file is self-contained and suitable
for sharing or archiving.

---

## 4. CI integration

### GitHub Actions

```yaml
- name: Validate Chainguard Libraries (JavaScript)
  env:
    ORG: ${{ vars.CHAINGUARD_ORG }}
  run: |
    chainctl auth login --identity-provider=google \
      --identity-token="${{ secrets.CHAINGUARD_IDENTITY_TOKEN }}"
    ./libraries-bulk-test-javascript.sh
```

Exit code `2` means an anomaly was detected and the step fails the pipeline.
Exit code `0` means all checks passed.

### Scheduled validation (cron)

Run nightly or weekly to catch registry drift:

```yaml
on:
  schedule:
    - cron: '0 6 * * 1'   # every Monday 06:00 UTC
  workflow_dispatch:        # also allow manual runs
```

### Testing your own dependency list

Each bulk script reads an editable list file. If it contains entries, those
packages are tested instead of the auto-sourced sample:

| Ecosystem  | File | Format |
|------------|------|--------|
| Python     | `packages-python.txt`     | PyPI name — `requests` |
| JavaScript | `packages-javascript.txt` | npm name — `@angular/core` |
| Java       | `packages-java.txt`       | Maven coordinate — `group:artifact` |

Blank lines and `#` comments are ignored. Override the path or disable the
malware bucket:

```sh
PACKAGES_FILE=./my-libs.txt ./libraries-bulk-test-python.sh
N_MALWARE=0 PACKAGES_FILE=./my-libs.txt ./libraries-bulk-test-javascript.sh
```

---

## 5. Output

Every bulk run writes a timestamped set to `./reports/`:

- `libraries-bulk-<eco>-<timestamp>.md` — summary: headline percentages,
  per-bucket breakdown, malware detail, anomalies.
- `libraries-bulk-<eco>-<timestamp>.csv` — full per-package detail for
  drill-down and audit.
- `libraries-bulk-<eco>-<timestamp>.html` — self-contained report, suitable
  for archiving or sharing.

`reports/` also caches downloaded package lists (`.top-pypi.json`,
`.npm-top.json`); delete them to force a refresh.

---

## 6. What each file does

### Runnable scripts

| Script | What it does |
|--------|--------------|
| `libraries-test-python.sh` | **Targeted Python validation.** Two specific checks: upstream fallback for a package Chainguard hasn't built, and that a known-malicious version is blocked. Pure bash + `curl`/`jq`. |
| `libraries-bulk-test-python.sh` | **Bulk Python validation.** Mixed sample (common / long-tail / known-malicious), classifies each outcome, writes `.md` + `.csv` + `.html`. |
| `libraries-bulk-test-javascript.sh` | **Bulk JavaScript (npm) validation.** Same, npm-specific. |
| `libraries-bulk-test-java.sh` | **Bulk Java (Maven) validation.** Same, Maven-specific. |
| `libraries-report-html.py` | Renders a run's `.csv` into a styled, self-contained `.html`. Auto-run by bulk wrappers; can also be run manually on any past run. |

### Supporting files

| File | Role |
|------|------|
| `libraries_bulk_core.py` | Shared engine for JS and Java bulk tests: HTTP, blocklist access, classification, report writing. |
| `libraries-bulk-test-*.py` | Python workers invoked by the matching `.sh` wrappers. |
| `packages-python.txt`, `packages-javascript.txt`, `packages-java.txt` | Editable dependency lists — supply your own packages to validate. |

---

## 7. Configuration (environment variables)

| Variable | Default | Applies to | Meaning |
|----------|---------|------------|---------|
| `ORG` | `fakecorp.meme` | all | Your Chainguard org. **Override for your environment.** |
| `N_COMMON` | 400 (Java 100) | bulk | # commonly-used packages to sample |
| `N_UNCOMMON` | 400 | bulk | # long-tail packages to sample |
| `N_MALWARE` | 200 | bulk | # known-malicious packages (`0` disables) |
| `COOLDOWN_DAYS` | 7 | bulk | cooldown window for the "held" classification |
| `MAX_WORKERS` | 16 (Java 12) | bulk | concurrency |
| `PACKAGES_FILE` | `packages-<eco>.txt` | bulk | path to your supplied dependency list |
| `TTL` | `4h` | all | lifetime of a newly minted pull-token |

Example:

```sh
ORG=your-org.example.com N_COMMON=200 N_UNCOMMON=200 N_MALWARE=50 \
  ./libraries-bulk-test-python.sh
```

---

## 8. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `ERROR: no Chainguard session` | Run `chainctl auth login --identity-provider=google`. |
| `could not obtain a <eco> pull-token for parent '<org>'` | `export ORG=` your org; ensure it's entitled (step 2c). |
| Everything classifies as `not_in_upstream` / 403s | Org isn't entitled for that ecosystem, or wrong `ORG`. |
| Java "malicious" bucket is 0 | The Maven blocklist is small and may currently be empty — expected. |
| First npm run is slow to start | Blocklist sampling phase; subsequent phases are fast. Reduce `N_*` for a quicker run. |
| Want to re-generate HTML from an old run | `python3 libraries-report-html.py reports/<run>.csv` |

---

## 9. How it works (reference)

### Package classification

Every package resolves to exactly one outcome:

| Outcome | Meaning |
|---------|---------|
| `built_inhouse` | Served from Chainguard-built artifact. |
| `upstream` | Served from the upstream mirror (fallback). |
| `cooldown_blocked` | Not served — published < `COOLDOWN_DAYS` ago. |
| `malware_blocked` | Not served — on the malware blocklist. |
| `not_in_upstream` | Not served — no upstream distribution exists. |
| `false_block` | **Anomaly** — clean, eligible, exists upstream, yet not served. |

Plus one served-side anomaly: **`false_allow`** — a blocklisted version that
was served. Scripts exit `2` when any `false_allow` is found.

### Per-ecosystem detection signals

| Ecosystem | Registry metadata | In-house signal | Blocklist `ecosystem` |
|-----------|-------------------|-----------------|-----------------------|
| Python | PEP 503 HTML index | artifact URL path (`/python/` vs `/python-upstream/`) | `pypi` |
| JavaScript | npm JSON | version's `dist.tarball` path (`/javascript/` vs `/javascript-upstream/`) | `npm` |
| Java | `maven-metadata.xml` + jar HEAD | HTTP `302` = in-house; `200` = upstream; `404` = not served | `Maven` |

### Rough runtimes (1,000 packages, `MAX_WORKERS=16`)

| Ecosystem | Time | Notes |
|-----------|------|-------|
| Python | ~2 min | ~28k blocklist prefetch + PyPI/registry requests |
| JavaScript | ~3–4 min | per-package npm-registry + membership requests |
| Java | varies | Maven Central search + per-jar probes |
