# Ledgerstone Bank: the same change, two supply chains

A demo of all five Chainguard products for a fictional regional commercial bank, Ledgerstone. It runs 90 minutes, with a 60-minute cut. Two real services are built, scanned and run live on the presenter's laptop. Then each product gets the same three beats: **before**, **after**, and what it means.

- `payments-api`: Spring Boot wire and ACH API (Java 21, Maven)
- `fraud-scoring`: Flask scoring service (Python)

Ledgerstone Bank is fictional. The vulnerabilities, findings and attack history shown in the demo are real and captured from live tools.

## Start here

| I want to | Read |
|---|---|
| Understand what the demo shows | This README |
| Set up my laptop for the first time | [RUNBOOK.md, Part 1](RUNBOOK.md#part-1-before-the-demo), "One time, per presenter", then [CHECKLIST.md](CHECKLIST.md) to tick off |
| Prepare for a demo | [RUNBOOK.md, Part 1](RUNBOOK.md#part-1-before-the-demo), "The day before" and "30 minutes before" |
| Run the demo | [RUNBOOK.md, Part 2](RUNBOOK.md#part-2-run-of-show): what to do and what to say, minute by minute |
| Fix something on stage | [RUNBOOK.md, Part 4](RUNBOOK.md#part-4-if-something-goes-wrong) |
| Clean up afterwards | [RUNBOOK.md, Part 5](RUNBOOK.md#part-5-after-the-demo) |

The short version, once your laptop is set up:

```sh
cd ~/Downloads/ledgerstone-bank-demo
git pull
./kit doctor
./kit warm
./kit ci-secrets
./kit up
```

Then open the link `./kit up` prints, and follow RUNBOOK.md.

## What changes, product by product

| Product | Today, on `main` | On Chainguard | Shown live with |
|---|---|---|---|
| Containers | `python:3.12`, `eclipse-temurin:21-jre`, `maven:3.9-eclipse-temurin-21` from Docker Hub | `cgr.dev/chainguard/python`, `jre`, `maven` | Console switch **1**, and `docker run` against both base images |
| Libraries | PyPI and Maven Central, live | Chainguard Repository (`libraries.cgr.dev`), same pins; remediated builds on the same version line | Console switches **2** and **3**, the malware lookup, and the policy list |
| Actions | Community actions named by tags: `actions/*`, `docker/*`, `aquasecurity/trivy-action`, `tj-actions/changed-files` | `chainguard-actions/*` drop-ins, pinned to a commit | Console switch **4**, `git ls-remote` on a tag, and the Chainguard App's pull request [#1](https://github.com/giogranda-chainguard/ledgerstone-bank-demo/pull/1) |
| Workspaces | A coding agent on the laptop, next to SSH keys and cloud credentials | The agent in a `chainctl develop` microVM, where every token is a placeholder | `demo/reach.sh` on the laptop, then in the session |
| Agent Skills | A skill copied from Slack into `.claude/skills/` | Installed from `skills.cgr.dev`, signed and hardened | `chainctl skills list`, `describe` and `install` |

## What's in this repo

| Path | What it is |
|---|---|
| `kit`, `kit.ini`, `demo/kit/` | The demo kit: a local console with one switch per product (below). `kit.ini` holds the customer name, Chainguard org and GitHub repo |
| `demo/reach.sh` | Lists what any process can reach: credential files, a `gh` token, ssh-agent keys and secret-named variables. Names and counts only. Inside a Workspaces session, it also quotes the session's guide on placeholders |
| `demo/pull-tokens.sh` | Mints short-lived Chainguard Libraries pull tokens |
| `demo/capture.py`, `demo/index.html`, `demo/results.js` | The static before and after page, a fallback if the kit can't run. `BUILD_APPS=1 python3 demo/capture.py` refreshes its numbers |
| `libraries-validation/` | The Chainguard Libraries validation scripts: upstream fallback, cooldown and the malware blocklist, against your org. Station 2 runs `libraries-test-python.sh`; the Python bulk test feeds the Libraries chart. Their own README covers setup |
| `RUNBOOK.md` | The presenter guide |
| `CHECKLIST.md` | Setup, in checklist form, with what's already done for the demo org |
| `payments-api/`, `fraud-scoring/`, `.github/workflows/ci.yml` | Ledgerstone's two services and CI, in their Today state |

## Branches

| Branch | What it is | Rule |
|---|---|---|
| `main` | Ledgerstone today. With every console switch off, the kit generates exactly these files | Keep it in the Today state |
| `demo/…` | Pushed by **Run CI**, one per switch combination | Never open or merge a pull request from one. GitHub's "Compare & pull request" banner offers it; ignore it |
| `guardener/_dot_github/workflows` | Pull request #1, opened by the Chainguard App | Leave it open. Never merge it |

There is no separate "after" branch. The console's **What changes** shows the full migration for any switch combination. Delete a feature branch once its pull request is merged.

## Materials

- The deck: [Ledgerstone Bank, Google Slides](https://docs.google.com/presentation/d/1PJr_V4rl3xgK0av42T9cQEP2DNz2HYH7zpkrELglgFw/edit). Its speaker notes carry the talk tracks.
- The story page, "Same Change, Two Supply Chains", and the static console, "Ledgerstone Before and After", are claude.ai pages owned by the demo's author. Ask them to share the links.

## The demo kit: switch products on and off, rebuild live

`./kit up` starts a local console on `127.0.0.1`. It has one switch per Chainguard product. **Rebuild and run** builds both services for the current switch positions, scans them with grype, starts them, and calls their endpoints. **Run CI** pushes the same combination to a `demo/…` branch and follows the GitHub Actions run.

| Switch | What it changes |
|---|---|
| Chainguard Containers | `FROM` lines in both Dockerfiles |
| Chainguard Libraries | Maven `settings.xml`, the pip index, build secrets, and CI credentials |
| Remediated libraries | Adds the `java-remediated` and `python-remediated` indexes, and moves the Spring Boot parent to its remediated build |
| Chainguard Actions | Every `uses:` line in CI, plus `.chainguard/actions.yaml` |

With every switch off, the generated files are exactly the files on this branch, so the diff the console shows is the change a team would make. `demo/kit/compose.py` holds those rules.

The console has three tabs: **Current state** (Ledgerstone today: its images, where they and their libraries come from, and every finding), **Before and after**, and **Cost impact** (the remediation work avoided, on [gauge](https://github.com/chainguard-dev/gauge)'s cost model, with its assumptions editable on the page). Each tab leads with one sentence and four figures (critical or high, exploited in real attacks, services with a shell, image size); Before and after adds the key lines the team changes beside a chart of what each product removes. Cost impact starts with critical and high CVEs only. **Show the evidence**, at the bottom of each tab, opens the detail for engineers. Each service card splits its image in two, by image layer: the **base image** (everything from the `FROM` image) and the **application dependencies** (what the Dockerfile adds: Maven jars or pip packages), with separate numbers and CVE lists for each. Each part also counts findings by exploit evidence, from the same grype scan: CVEs expected to be exploited in the next 30 days (the sum of EPSS), CVEs with a 1%+ chance, known exploited (CISA KEV), and critical or high findings whose fix has been out over a year. A "Both services" line above the cards adds up the first three. `./kit rescan` refreshes these from the current grype database without rebuilding. Each card also names the base images and the repository its libraries came from, and lists its 25 highest-risk CVEs with CVSS, EPSS and severity; each CVE opens its NVD or GitHub advisory, and a KEV tag opens CISA's entry. Under each card, a spotlight shows today's worst finding, and whether it is still in the current build. Distro ratings of Low or Negligible are left out of the spotlight. **Suggested fix order**, at the bottom of Current state and in the evidence on Before and after, tags each CVE Fix now (on CISA KEV, whatever its rating), Fix next (EPSS 10%+, or critical with a fix out), Schedule (other critical or high with a fix) or Track (critical or high with no fix), counts each group for both services, and lists the Fix now and Fix next CVEs with the version that fixes each. It's a suggested order from the scan, worked out in the page from the saved results, so it needs no rescan; the CVE lists on each card are sorted the same way. **How the base images are built** (optional, needs `cpc` on PATH) measures each service's runtime base image with cpc (container-provenance-check, from the internal `chainguard-sandbox/compete-toolkit` repo): whether its publisher signed it, signed build provenance (SLSA), a signed SBOM listing every package, every installed package against its distribution's signed index, and whether the language runtime sits outside any package (in `/usr/local` or `/opt` with no package owning it). It adds four rows to the Base image card on Before and after, with an ⓘ table per service, and a table under "The images" on Current state. Rebuild and `./kit rescan` run it, and results are kept for 24 hours in `.kit/provenance.json`, so a live rebuild doesn't wait on it. Without cpc, the console leaves these out. **Run the breach check**, under "Assume breach", shows what an attacker who got code running would find in each image: the user it runs as, plus a shell, download tools, package managers, compilers and ssh. For each tool, it starts a throwaway container with networking off and runs that tool by name, so it works on images without a shell. **How this was scanned**, at the bottom, records the grype version, the database build date and when each data source was captured.

### Set up for your own account

1. Copy this repo, then `cp kit.local.ini.example kit.local.ini` and fill it in: customer name, your Chainguard org, your GitHub repo, and under `[pipeline]` the customer's own tools (artifact manager, scanner, registry, deploy). The console's map draws their pipeline from these; a blank stage shows as missing. `kit.local.ini` is gitignored and any key in it replaces the same key in `kit.ini`, so leave `kit.ini` alone and pulling updates won't conflict. `./kit up` prints which settings files it read.
2. `./kit doctor` checks docker, grype, chainctl, git, gh, cpc (optional), your sign-ins, the Libraries, Actions and Skills entitlements, and the CI secrets. It doesn't check Workspaces: run `chainctl plans describe --parent YOUR_ORG` for that.
3. `./kit warm` builds and scans every combination once, about 10 to 15 minutes. Do this before the demo: the first fetch of an artifact through Libraries can be slow or fail once, and later rebuilds come from the cache.
4. Optional, for **Run CI** with Libraries on: `./kit ci-secrets` stores short-lived pull tokens as repo secrets. It asks first. Delete the secrets after the demo.
5. `./kit up`, then open the URL it prints.

### Safety

- The console listens on 127.0.0.1 only, and it rejects requests without the session key printed at start-up or with any other Host header. So another web page can't drive it.
- It runs a fixed set of commands. Pull tokens are minted with `chainctl`, kept in memory, passed to builds as BuildKit secrets, and redacted from every log line the browser sees.
- Run CI only pushes `demo/…` branches, with `--force-with-lease`. They exist for the console's CI section; never merge one.
- `demo/reach.sh` tests files for existence and counts variables by name. It never prints, copies or sends a secret.
- The breach check only starts each tool with `--version`, with `--network none` and `--rm`. It never downloads, installs or changes anything.
- State and results live in `.kit/`, which git ignores.
