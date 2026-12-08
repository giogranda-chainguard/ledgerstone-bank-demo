# Demo environment checklist

Do steps 1 to 9 once, at least a day before your first demo. Step 10 is for the day before and the morning of each demo. [RUNBOOK.md](RUNBOOK.md) is the presenter guide: what to click and what to say.
Items marked **verify** are claims the demo makes that haven't been checked yet. Don't present one until it's ticked.

## 0. The demo kit

- [ ] `./kit doctor` passes
- [ ] `./kit warm` the day before, so every combination is cached
- [ ] `./kit up`, then rebuild **Today** once and **All Chainguard** once, so both columns have numbers
- [ ] **Run the breach check** once, so the Assume breach table is filled
- [ ] `./kit ci-secrets`, then **Run CI** on All Chainguard once, so the console links a passing run

## 1. Chainguard sign-in and org

- [ ] `chainctl auth login --social-login=google` with your Chainguard account (GitHub sign-in maps to a personal identity that can't see the demo org)
- [ ] `chainctl iam organizations list` shows `fakecorp.meme`
- [ ] `export ORG=fakecorp.meme` in both terminals

## 2. Libraries entitlements (Python and Java, with upstream fallback)

- [ ] `chainctl libraries entitlements create --parent "$ORG" --ecosystems=PYTHON --policy=chainguard_and_upstream`
- [ ] `chainctl libraries entitlements create --parent "$ORG" --ecosystems=JAVA --policy=chainguard_and_upstream`
- [ ] `source demo/pull-tokens.sh` succeeds

## 3. Fresh Libraries runs against the demo org

The current report is from August, ran against `sales-engineering`, and listed 6 anomalies. Replace it.

- [ ] In the scripts repo, run `ORG=fakecorp.meme ./libraries-bulk-test-python.sh`, then `./libraries-bulk-test-java.sh`
- [ ] Read the anomalies section. If any "served despite blocklist" rows remain, know what they are before the demo. They're usually blocklist false positives on popular packages.
- [ ] `ORG=fakecorp.meme ./libraries-test-python.sh` passes (this is the live Station 2 command)
- [x] `chainctl libraries policy binding list --parent fakecorp.meme` shows `default-7d-cooldown` in ENFORCE mode for all five ecosystems (December 8). The demo only lists it; don't run `policy enable` on this org
- [ ] **verify** Slide 11's "30 days" preview window, before you say it out loud

## 4. Containers

- [x] FIPS images in the org: no plain FIPS JRE; `adoptium-jdk-fips` and `custom-python-fips` exist (checked Dec 7)
- [ ] `brew install cosign`, then rehearse a signature check. Take the exact verify command from the image's provenance page in the Chainguard Console; don't type the identity flags from memory.
- [ ] Pre-pull every image named in `demo/capture.py`, and run `grype db update`

## 5. App images through Chainguard Libraries

- [ ] `source demo/pull-tokens.sh && BUILD_APPS=1 python3 demo/capture.py`
- [ ] Both `after` images build. Run each one and call it: `curl localhost:8000/healthz`, then POST to `localhost:8080/v1/payments`. The build mechanics were already tested against the public registries.

## 6. Pinned-version CVE backports

- [x] Remediated Java (checked Dec 7): `spring-boot-starter-parent 3.2.12-0.cgr.1` and `tomcat-embed-core 10.1.33-0.cgr.2` exist; `spring-webmvc 6.1.15` has none. With the remediated parent, grype shows payments-api at 52 critical and high, down from 94
- [x] Remediated Python (checked Dec 7): `werkzeug 2.3.7+cgr.3` exists on `python-remediated/simple/`; jinja2 3.1.2, requests 2.31.0, flask and gunicorn have none

## 7. GitHub and the Chainguard App

- [x] Push the repo, private: `gh repo create brumef2g2/ledgerstone-bank-demo --private --source . --push`, then `git push -u origin after`
- [x] `chainctl actions entitlements list --parent "$ORG"`, and create the entitlement if it's missing (`fakecorp.meme`: entitled December 7)
- [x] `chainctl actions discover .` lists all 7 actions with a Chainguard equivalent at the same version
- [x] Install the Chainguard App on `brumef2g2`, scoped to this repo (https://github.com/apps/chainguard-guardener)
- [x] `chainctl guardener github link --github-org brumef2g2 --parent fakecorp.meme`. Check with `chainctl guardener github status`. A private repo needs the link.
- [ ] Only if the repo restricts actions (Settings > Actions > General > Allow select actions): add `chainguard-actions/*`. The demo repo allows all actions, so skip this unless you change that
- [x] Pre-stage the migration PR: `.chainguard/actions.yaml` is on `main` (PR #3), then `chainctl guardener github migrate create brumef2g2/ledgerstone-bank-demo --parent fakecorp.meme` opened PR #4. Leave #4 open; don't merge it.
- [ ] Repo secrets for CI with Libraries on: `./kit ci-secrets` sets `CHAINGUARD_JAVA_IDENTITY_ID`, `CHAINGUARD_JAVA_TOKEN`, `CHAINGUARD_PYTHON_IDENTITY_ID` and `CHAINGUARD_PYTHON_TOKEN`, valid 72 hours. Rerun it within 72 hours of each demo, and delete the secrets afterwards (RUNBOOK.md, Part 5)
- [x] Pull request #4 shows four passing checks, with both services built. If `main` changes, `gh pr update-branch 4 --rebase --repo brumef2g2/ledgerstone-bank-demo`
- [ ] Hardened actions send a usage event to `actions.enforce.dev`. Nothing to do on GitHub-hosted runners.

## 8. Workspaces and Skills (both beta)

- [x] Workspaces is active on `fakecorp.meme`: `chainctl plans describe --parent fakecorp.meme` shows the Enterprise plan with `workspaces | active` (December 8). No `chainctl develop init` needed; that signs an org up for the Starter plan
- [x] `chainctl develop github login` as @brumef2g2, and the chainguard-develop GitHub App installed on `brumef2g2` for this repo (December 8)
- [ ] If the first session asks for terms, stop: `chainctl develop accept-terms` accepts the Secured Platform Terms and the MSLA for the whole org, and is the org owner's call
- [x] `chainctl develop --parent fakecorp.meme` opens a session (December 8, `fresh-delta`). Inside it, `reach.sh` finds no key files and 2 placeholders, `gh auth status` works, and `claude --version` runs
- [ ] At the connector checklist on first attach, press `n` then Enter, so the session gets none of your claude.ai connectors. If it says your answers weren't kept, run `chainctl develop creds SESSION --parent fakecorp.meme --source claude-connectors=off`
- [ ] Inside the session, `gh api user --jq .login` prints `brumef2g2`
- [x] `sh demo/reach.sh` on the laptop (December 8: 6 reachable). Check its list again before each demo
- [x] `chainctl skills entitlements list --parent "$ORG"` shows an entitlement (`fakecorp.meme`: yes, December 7)
- [x] `chainctl skills list --group public --recursive` returns the hardened catalog. It moved from `chainguard/` to `public/`.
- [ ] Optional, only to push a private skill: `chainctl skills accept-terms --group "$ORG"` (accepts legal terms for the org; ask the org owner)
- [ ] **verify** The exact `chainctl skills harden` syntax for a local directory, before showing it
- [ ] Record a 2-minute fallback video of Station 4: `reach.sh` on the laptop, then in the session

## 9. Screens

- [ ] Terminals at 20 pt or larger, with a clean prompt and no history suggestions
- [ ] Terminal A shows filenames only. Never run anything that prints a token.
- [ ] Notifications off, and only one browser profile open

## 10. Each demo

The day before:

- [ ] `git pull`, `./kit doctor`, `./kit warm`, `./kit ci-secrets` (RUNBOOK.md, Part 1)
- [ ] Rebuild **Today** and **All Chainguard**, run the breach check, and **Run CI** once
- [ ] Pull request #4 still has four passing checks

The morning of:

- [ ] `chainctl auth status` is valid in Terminal A
- [ ] `./kit up`, press **Today**, and open every screen listed in RUNBOOK.md, Part 1, in order
- [ ] Optional, for the static fallback console: `BUILD_APPS=1 python3 demo/capture.py`, then republish it with the new `results.js`
