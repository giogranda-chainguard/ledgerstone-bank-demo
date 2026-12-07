# Demo environment checklist

Do steps 1 to 9 at least a day before the demo, and step 10 on the morning of it.
Items marked **verify** are claims the demo makes that haven't been checked yet. Don't present one until it's ticked.

## 1. Chainguard sign-in and org

- [ ] `chainctl auth login`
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
- [ ] **verify** Create the `ledgerstone-cooldown` policy and rehearse `--mode=PREVIEW`, following the Repository policies docs. The runbook's `policy enable` command assumes the policy already exists.

## 4. Containers

- [ ] **verify** A FIPS JRE exists in the org: `chainctl images repos list --parent "$ORG" | grep -i fips`
- [ ] `brew install cosign`, then rehearse a signature check. Take the exact verify command from the image's provenance page in the Chainguard Console; don't type the identity flags from memory.
- [ ] Pre-pull every image named in `demo/capture.py`, and run `grype db update`

## 5. App images through Chainguard Libraries

- [ ] `source demo/pull-tokens.sh && BUILD_APPS=1 python3 demo/capture.py`
- [ ] Both `after` images build. Run each one and call it: `curl localhost:8000/healthz`, then POST to `localhost:8080/v1/payments`. The build mechanics were already tested against the public registries.

## 6. Pinned-version CVE backports

- [ ] **verify** Whether Chainguard Libraries serves a remediated `tomcat-embed-core` 10.1.33 or `spring-webmvc` 6.1.15. If it does, it's the strongest moment in Station 2. If it doesn't, use the general statement in the runbook.
- [ ] **verify** The same question for `jinja2` 3.1.2 or `requests` 2.31.0 on the remediated Python index

## 7. GitHub and the Chainguard App

- [ ] Push the repo, private: `gh repo create brumef2g2/ledgerstone-bank-demo --private --source . --push`, then `git push -u origin after`
- [ ] `chainctl actions entitlements list --parent "$ORG"`, and create the entitlement if it's missing
- [ ] Install the Chainguard App on `brumef2g2`, scoped to this repo
- [ ] `chainctl guardener github link`
- [ ] Settings > Actions > General > Allow select actions: add `chainguard-actions/*`
- [ ] Pre-stage the migration PR. On a branch off `main`, add only `.chainguard/actions.yaml` (copy it from `after`) and push it. Wait for the app to open its migration PR, then let its checks finish.
- [ ] Repo secrets for the `after` workflow: `CHAINGUARD_JAVA_IDENTITY_ID`, `CHAINGUARD_JAVA_TOKEN`, `CHAINGUARD_PYTHON_IDENTITY_ID`, `CHAINGUARD_PYTHON_TOKEN`. Use a pull token whose TTL covers the demo date; rotate it afterwards.
- [ ] Hardened actions send a usage event to `actions.enforce.dev`. Nothing to do on GitHub-hosted runners.

## 8. Workspaces and Skills (both beta)

- [ ] `chainctl develop init` for `fakecorp.meme`, then confirm the free allowance is active
- [ ] Run `chainctl develop` in this repo once, end to end: the session opens, `claude` starts, and `gh auth status` works inside it
- [ ] `chainctl skills list --group chainguard --recursive` returns the catalog
- [ ] **verify** The exact `chainctl skills harden` syntax for a local directory, before showing it
- [ ] Record a 90-second fallback video of Terminal B

## 9. Screens

- [ ] Terminals at 20 pt or larger, with a clean prompt and no history suggestions
- [ ] Terminal A shows filenames only. Never run anything that prints a token.
- [ ] Notifications off, and only one browser profile open

## 10. Morning of

- [ ] `BUILD_APPS=1 python3 demo/capture.py`, so the scan dates are today
- [ ] Republish the console with the new `results.js`
- [ ] Open every screen listed in RUNBOOK.md, in order
