# Setup checklist

Everything to set up before the first demo, and what to check before each one. [RUNBOOK.md](RUNBOOK.md) is the presenter guide: what to click and what to say.

Two kinds of item:

- **Org and repo** items were done once for `0-cve.com` and `giogranda-chainguard/ledgerstone-bank-demo`, and are ticked with the date they were checked. Redo them only on a new org or a new copy of the repo.
- **Your laptop** items are per presenter. Do them yourself, even when the org items are ticked.

`./kit doctor` checks most of sections 1 and 2 for you. Every command here is safe to paste into zsh.

## 1. Your laptop: tools and sign-in

- [ ] Docker Desktop running, and `grype`, `chainctl`, `git` and `gh` on your PATH. `./kit doctor` names anything missing
- [ ] `grype db update`
- [ ] `chainctl auth login` with your Chainguard Google account. A GitHub sign-in maps to a personal identity that can't see the demo org
- [ ] `gh auth login` as an account with access to `giogranda-chainguard/ledgerstone-bank-demo`
- [ ] `./kit doctor` prints `Ready.` (reference laptop: December 8)

## 2. Org: Chainguard access on `0-cve.com`

- [x] Libraries entitled for Java and Python, with upstream fallback (December 28, `./kit doctor` and `chainctl libraries entitlements list`). On a new org: `chainctl libraries entitlements create --parent "$ORG" --ecosystems=PYTHON --policy=chainguard_and_upstream`, then the same with `--ecosystems=JAVA`
- [x] Actions entitled (December 28, `./kit doctor`). `chainctl actions entitlements list --parent "$ORG"`
- [x] Skills entitled (December 28, `./kit doctor`). `chainctl skills entitlements list --parent "$ORG"`
- [x] Workspaces active: `chainctl plans describe --parent 0-cve.com` shows the Enterprise plan with `workspaces | active` (December 28). Don't run `chainctl develop init`: it signs an org up for the Starter plan
- [x] Libraries policy: `chainctl libraries policy binding list --parent 0-cve.com` shows four bindings, all in `ENFORCE` mode: `default-7d-cooldown` for Python, Java and .NET, and `migrated-cooldown` for JavaScript, whose cooldown is off (December 28). Ledgerstone only pulls Python and Java. The demo only lists it. Never run `policy enable` on this org: it can change an enforced binding's mode
- [ ] Only to push a private skill, which the demo doesn't do: `chainctl skills accept-terms --group "$ORG"` accepts legal terms for the org. Ask the org owner

## 3. Repo: GitHub and the Chainguard Apps

- [x] The repo is public on GitHub, with `main` as the demo's **Today** state (December 28). It has to be public: the Chainguard App's settings on `0-cve.com` cover public repositories only. With every console switch off, `python3 demo/kit/compose.py` prints `baseline matches today's files`
- [x] The Chainguard App (chainguard-guardener) is installed on `giogranda-chainguard`, with access to this repo, and linked to `0-cve.com`: `chainctl guardener github status --parent 0-cve.com` (December 28)
- [x] Pull request [#1](https://github.com/giogranda-chainguard/ledgerstone-bank-demo/pull/1), opened by the App, has four passing checks (December 28). To have the App open or refresh it without waiting for its schedule: `chainctl guardener github migrate create giogranda-chainguard/ledgerstone-bank-demo --parent 0-cve.com`. Leave it open and never merge it. If `main` changes, `gh pr update-branch 1 --rebase --repo giogranda-chainguard/ledgerstone-bank-demo`
- [ ] The chainguard-develop GitHub App is installed on `giogranda-chainguard` for this repo, so Workspaces sessions can use GitHub
- [ ] Your laptop: `chainctl develop github login`, to connect your own GitHub account to sessions
- [ ] Each demo: `./kit ci-secrets` within 72 hours. It stores four Libraries pull tokens as repo secrets for **Run CI**. Delete them afterwards (RUNBOOK.md, Part 5)

Never open a pull request from a `demo/…` branch. **Run CI** pushes one each time, and GitHub offers a "Compare & pull request" banner for it. Merging one replaces `main`'s Today files with that switch combination.

## 4. Your laptop: the kit

- [ ] `./kit warm`: builds and scans every combination, 10 to 15 minutes
- [ ] `./kit up`, open the link it prints, then **Rebuild and run** on **Today** and on **All Chainguard**
- [ ] **Run the breach check**, under "Assume breach"
- [ ] **Run CI** on All Chainguard, so the console links a passing run

## 5. Your laptop: Station 2, Libraries

- [x] From the repo root: `ORG=0-cve.com ./libraries-validation/libraries-test-python.sh` passes. It's the live Station 2 command (December 28: 2 passed, 0 failed. Its `bbot 3.0.0.6rc0` target is no longer on the blocklist, so that check reports SKIP; `tennacity 1.2.2` is blocked with a 404)
- [x] `chainctl libraries packages malware list --ecosystem PYTHON --package litellm --version 1.82.8` returns a row (December 28)
- [ ] Optional: the bulk tests, `ORG=0-cve.com ./libraries-validation/libraries-bulk-test-python.sh` and `ORG=0-cve.com ./libraries-validation/libraries-bulk-test-java.sh`. Their reports go to `libraries-validation/reports/`, which isn't checked in. The next `python3 demo/capture.py` reads the newest Python report into the Libraries chart; without one, the chart keeps its saved results. If any "served despite blocklist" rows show up, know what they are before a room asks

## 6. Your laptop: Station 4, Workspaces and Skills

- [ ] `sh demo/reach.sh` on the laptop. Read its list before any room does (reference laptop: 6 reachable)
- [ ] `chainctl develop --parent 0-cve.com` opens a session. The first time, it asks which claude.ai connectors the session may use: press `n`, then Enter. If it then says your answers weren't kept, run `chainctl develop creds SESSION --parent 0-cve.com --source claude-connectors=off`
- [ ] If the session asks you to accept terms, stop: that's the org owner's call
- [ ] Inside the session: `sh demo/reach.sh` finds no key files and 2 placeholders, and quotes the session's guide. `gh api user --jq .login` prints your GitHub login. `claude --version` runs (reference: December 8)
- [ ] Detach with Ctrl+], then `d`, then Enter. Don't pick "keep running 4h": it holds your terminal until you press Ctrl-C
- [ ] `chainctl skills list --group public --recursive` returns the hardened catalog. It moved from `chainguard/` to `public/` (December 7)
- [ ] Record a 2-minute fallback video: `reach.sh` on the laptop, then in the session, then `gh api user --jq .login`

## 7. Facts the demo states, and when they were checked

- [x] Scan numbers: grype 0.124.0, December 28. RUNBOOK.md's figures come from this scan. Image sizes are the console's, the compressed size from `docker image inspect`. `./kit warm` rescans; trust the screen if it differs
- [x] Remediated Java: `spring-boot-starter-parent 3.2.12-0.cgr.1`, `tomcat-embed-* 10.1.55-0.cgr.2`, `jackson-databind` and `jackson-core 2.15.4-0.cgr.1` and `micrometer-core 1.12.13-0.cgr.3` resolve for 0-cve.com (December 28, `./kit warm`). With Chainguard Containers and Libraries on, they take payments-api from 114 to 63 critical and high (December 28, grype 0.124.0; the payments-api talk track in RUNBOOK.md uses these numbers)
- [x] Risk across both services, Today → All Chainguard: expected exploits in 30 days 10.7 → 0.52, CVEs at 1%+ EPSS 118 → 8, KEV 2 → 0, critical or high with a fix out over a year 16 → 2 (both gunicorn 21.2.0). fraud-scoring critical and high is 487 with today's database (December 9)
- [x] grype's database includes Chainguard's Libraries VEX feed (`chainguard-libraries` provider); `--vex` with the feed's documents changes no counts (December 8)
- [x] Remediated Python: `werkzeug 2.3.7+cgr.3` exists; jinja2 3.1.2, requests 2.31.0, flask and gunicorn have none (December 7)
- [x] FIPS: no plain FIPS JRE in the org; `adoptium-jdk-fips` and `custom-python-fips` exist (December 7)
- [x] CISA KEV: `tj-actions/changed-files` is CVE-2025-30066 (added March 18, 2025), and Trivy is CVE-2026-33634 (added March 26, 2026) (December 8)
- [x] Workspaces: the session's guide says no credential of any kind is in the guest, and the `gh` and Claude tokens are placeholders (December 8)
- [ ] Optional, not in the run of show: `brew install cosign`, and rehearse a signature check. Take the exact verify command from the image's provenance page in the Chainguard Console; don't type the identity flags from memory

## 8. Your laptop: screens

- [ ] Terminals at 20 pt or larger, with a clean prompt and no history suggestions
- [ ] Terminal A shows filenames only. Never run anything that prints a token
- [ ] Notifications off, and only one browser profile open

## 9. Each demo

RUNBOOK.md, Part 1, has the exact steps for the day before and the 30 minutes before, and Part 5 has the cleanup. In short:

- [ ] The day before: `git pull`, `./kit doctor`, `./kit warm`, `./kit ci-secrets`, `./kit up`, then rebuild **Today** and **All Chainguard**, run the breach check, and **Run CI**. Check pull request #1 still has passing checks
- [ ] The day before: wake the Workspaces session and `git pull` inside it. A paused session is deleted after 5 days; if it's gone, the next `chainctl develop` opens a new one (section 6)
- [ ] 30 minutes before: `chainctl auth status` is valid, `./kit up` is running on **Today**, and every screen is open in order
- [ ] After: stop the services, delete the CI secrets, detach the session
