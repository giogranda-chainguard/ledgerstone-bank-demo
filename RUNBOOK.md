# Presenter guide: Ledgerstone Bank, same code, two supply chains

A 90-minute demo, with a 60-minute cut, for a CISO who may leave early, a CIO or VP Eng, and AppSec and platform engineers who stay. The business case and audit are done by minute 14. At 0:14 we show how we'd prove it and ask the economic buyer who owns the go/no-go. We don't propose the POV until the practitioners have seen the proof, after the recap.

Each station gets four beats: **show** it live today, **tell** what it means on the slide, **show** it again on Chainguard, then **ask any vendor**. That last line, at the bottom of each station slide, turns our differentiator into a question the bank can put to anyone they evaluate. The slides stay vendor-neutral; named competitor detail is in each station's speaker notes, for presenters only. [go/pov-differentiation](https://docs.google.com/spreadsheets/d/14b3g6BVIuWBMD-dOmsKnSfZfHbIE0EwXtOMY1LxPSqI) has the full test cases behind each line.

| Part | What it covers |
|---|---|
| [1. Before the demo](#part-1-before-the-demo) | One-time setup, the day before, and the 30 minutes before |
| [2. Run of show](#part-2-run-of-show) | Minute by minute: what to do and what to say |
| [3. The 60-minute cut](#part-3-the-60-minute-cut) | What to drop when the slot is shorter |
| [4. If something goes wrong](#part-4-if-something-goes-wrong) | Recovery, one row per failure |
| [5. After the demo](#part-5-after-the-demo) | Cleanup |
| [6. Questions to expect](#part-6-questions-to-expect) | Answers, with the caveats |

[CHECKLIST.md](CHECKLIST.md) is the one-time setup in checklist form. The deck's speaker notes carry the same talk tracks in short form.

Scan numbers were checked on December 7, 2026, with grype 0.119; the Actions and Workspaces steps on December 8. Rescan before each demo (see "The day before"). If a number on screen differs from this guide, trust the screen and say the screen's number.

Every code block in this guide is safe to paste into zsh as is. There are no inline `#` comments, because zsh doesn't treat a pasted `#` as a comment by default.

---

## Part 1: Before the demo

### One time, per presenter (about an hour)

The org and repo setup is already done for `0-cve.com` and `giogranda-chainguard/ledgerstone-bank-demo`. What's left is your own laptop. [CHECKLIST.md](CHECKLIST.md) has every item; these are the steps in order.

1. Sign in, and clone this repo. The Libraries validation scripts are in it, in `libraries-validation/`:

```sh
chainctl auth login
gh auth login
cd ~/Downloads
gh repo clone giogranda-chainguard/ledgerstone-bank-demo
cd ledgerstone-bank-demo
```

2. Check the kit. Every line should say `[ok]`, ending with `Ready.`:

```sh
./kit doctor
```

3. Connect your GitHub account to Workspaces sessions. A browser window opens:

```sh
chainctl develop github login
```

4. Check what the laptop exposes, so nothing surprises you on stage. It prints names and counts only:

```sh
sh demo/reach.sh
```

5. Open a Workspaces session, so the first-time questions happen now and not on stage:

```sh
chainctl develop --parent 0-cve.com
```

When it asks which claude.ai connectors the session may use, press `n` to deselect all, then Enter. If it asks you to accept terms, stop: that's the org owner's call. Inside the session, run these one at a time:

```sh
sh demo/reach.sh
```

```sh
gh api user --jq .login
```

`reach.sh` should find no key files, count 2 placeholders, and quote the session's guide saying so. `gh api user` should print your GitHub login. Then press Ctrl+], then `d`, then Enter to detach.

6. Check the Station 2 script, from the repo root:

```sh
ORG=0-cve.com ./libraries-validation/libraries-test-python.sh
```

7. Record a 2-minute fallback video of steps 4 and 5, with QuickTime or Cmd+Shift+5.

8. Install cosign and rehearse the Station 1 provenance step. `./kit doctor` doesn't check cosign. These two commands should print a verified signature and an SPDX SBOM:

```sh
cosign verify --certificate-oidc-issuer-regexp='.*' --certificate-identity-regexp='.*' cgr.dev/chainguard/python:latest | jq
```

```sh
cosign download attestation --platform linux/amd64 --predicate-type https://spdx.dev/Document cgr.dev/chainguard/python:latest | jq -r '.payload' | base64 -d | jq -r '.predicate' | head -40
```

### The day before (about 30 minutes, mostly waiting)

In this repo, on `main`:

```sh
git pull
./kit doctor
./kit warm
./kit ci-secrets
./kit up
```

- `./kit doctor`: every line should say `[ok]`, with `Ready.` at the end.
- `./kit warm` rebuilds and rescans all 6 combinations, so the numbers and EPSS are current. If the images are already built and only the grype database changed, `./kit rescan` rescans them in a few minutes without rebuilding.
- `./kit ci-secrets`: answer `y`. It stores Libraries pull tokens for CI, valid 72 hours.
- `./kit up` prints `open: http://127.0.0.1:8787/#k=...`. Leave that terminal open.

Open the link `./kit up` printed, then in the console:

1. Press **Today**, then **Rebuild and run**. Wait for the drawer at the bottom to show every step done.
2. Press **All Chainguard**, then **Rebuild and run**.
3. Scroll to "Assume breach" and press **Run the breach check**.
4. Press **More**, then **Run CI**, and let it finish (about 8 minutes). The "CI on GitHub" section then links a passing run for the All Chainguard combination.
5. Check that `main` is still the "before": `grep -c chainguard-actions/ .github/workflows/ci.yml` prints 0. If it doesn't, someone merged a Chainguard App pull request; revert it before the demo.
6. Wake the Workspaces session and update it. In a second terminal, `chainctl develop --parent 0-cve.com`, then `git pull` inside it, then detach (Ctrl+], `d`, Enter). A paused session is deleted after 5 days without an attach; if it's gone, this opens a new one, so answer the first-time questions as in the one-time steps.

When Run CI pushes a `demo/…` branch, GitHub offers a "Compare & pull request" banner. Ignore it. Never open or merge a pull request from a `demo/…` branch: it would replace `main`'s Today files.

### 30 minutes before

1. Close everything you don't need. Notifications off, one browser profile, terminals at 20 pt or larger.
2. If the console isn't running: `./kit up` and open the new link. The key in the link changes every start, and leaves the address bar once the page loads.
3. In the console, press **Today**. Both columns now show today's build; the switches are all off.
4. Open these, in this order:
   1. The deck
   2. The kit console, on **Today**
   3. Terminal A, "laptop": this repo, on `main`
   4. Terminal B, "Chainguard": this repo, ready for `chainctl develop --parent 0-cve.com`. Run it once now to wake the session, then detach, so it resumes in seconds on stage
   5. GitHub: pull request [#1](https://github.com/giogranda-chainguard/ledgerstone-bank-demo/pull/1) in one tab, and the HARDENING.md for `chainguard-actions/aquasecurity-trivy-action` in another
   6. The fallback recording of Station 4
5. Run `chainctl auth status` in Terminal A. If it says the session expired, `chainctl auth login` now, not on stage.

### How the console works (read once)

- **Four switches**, keys 1 to 4, each with its product icon: Containers, Libraries, Remediated (needs Libraries on), Actions. **Today** and **All Chainguard** set them all at once.
- **Every combination is already built.** Flipping a switch shows that combination's saved results at once: the left column is always Today, the right column is "This build", or "With Chainguard" when the three image switches are on. **Rebuild and run** rebuilds, rescans and restarts the services for real; from the cache it takes about a minute, and the drawer shows each step and the log.
- **Three tabs**, under the switches. Each one says one thing, in one sentence, with four figures under it. The switches work the same on every tab.
  - **Current state**: "702 critical and high CVEs. 2 being exploited in real attacks." Figures: critical or high, exploited, services with a shell, image size. Then **Where the software comes from**: three source lanes (base images, libraries, CI actions), each red with the risk it brings in and its critical or high count, flowing through Ledgerstone's own pipeline: artifact manager, build and CI with its scan step, registry, production. Ledgerstone's artifact manager is JFrog Artifactory, drawn with JFrog's own logo: today it caches whatever Docker Hub, PyPI and Maven Central serve, so the red lines run through it unchanged ("Same risk, stored"). Its Trivy step reports and never blocks, so 702 critical or high reach the registry. Then **The images**: each service's base image and where it's from, where its libraries come from, size, shell, and critical or high in the base image and in the libraries.
  - **Before and after**: "Same code. 90% fewer critical and high CVEs. None being exploited." The same four figures, Today → this build. Then the same map, following the switches: a lane turns green (✓ Secured) when its switch is on, amber (◐ Partly secured) for Libraries without Remediated, since the same versions keep their CVEs. The pipeline stages stay where they are; only the sources change, and the Artifactory box now proxies Chainguard ("One remote per ecosystem": container images, Maven and pip each have their own). The scan step and the production panel show the totals. Then side by side: **What your team changes** (the key lines of each changed file: the `FROM` lines for a Dockerfile, the repository URLs for Libraries, with a note that at a bank they go on the Artifactory remote) and **What each product removes** (one bar per product: 702, Containers −583, Libraries no change, Remediated −52, 67).
  - **Cost impact**: "3,041 engineering hours back in the first year", on [gauge](https://github.com/chainguard-dev/gauge)'s cost model, critical and high only to start (see the Recap). Under the figures, **Remediation cost, year by year**: one pair of bars per period (the existing backlog, fixed once, then the new CVEs of years 1, 2 and 3), Today beside Chainguard, with what each period saves under it. The backlog and year 1 together are the first-year figure; all four add up to the three-year one. Hover a period for hours and dollars.
- **Show the evidence**, at the bottom of each tab, opens everything an engineer might ask for: the per-service cards, every CVE, How this was scanned, and on Before and after also the breach check, the full **What changes** diff and CI. It stays open across tabs until you press **Hide the evidence**. Keep it closed for the story; open it when someone asks "which CVE?" or "what scanner?"
- **Rebuild and run** is next to the switches. **Run CI** and **Stop services** are under **More**.
- **The pipeline in the map** comes from `kit.ini` `[pipeline]`: the CI system, artifact manager, scanner (and whether it blocks), registry and deploy tool. For another customer, name their tools there and restart `./kit up`; leave a stage blank and the map shows it as missing rather than inventing one. With an artifact manager named, the map says it caches what upstream serves today, and proxies Chainguard once the switches are on. JFrog Artifactory is drawn with JFrog's official logo (light and dark files from the partner logos in Drive); any other name is shown as text. The demo's own builds pull directly, not through an artifact manager, and the caption says so: the counts would be the same, because an artifact manager caches the same packages. The CVE counts are always grype's, from this laptop, and the caption says so; the customer's scanner will report its own.
- **Why some CVEs remain with Libraries on.** With Remediated on, the Libraries lane reads "52 CVEs fixed, same release lines" and "65 still open". Under the map, **ⓘ Why 65 critical or high remain in the libraries** is closed by default; open it when someone asks "if you're using Chainguard Libraries, why are there still 65?" One bar splits the 117 into three: 52 fixed by Chainguard builds on the release lines they use (green), 55 fixed upstream in a newer release (amber), and 10 with no fix listed for their release line (grey). Most of the green is Tomcat moving from 10.1.33 to Chainguard's 10.1.55 build, a newer patch release on the same line: 47 findings go with that move, and 10 are fixes Chainguard added to its builds. The newer Tomcat also brings 6 findings that 10.1.33 didn't have, which is why those add up to more than 52; the panel spells out the arithmetic. So don't call the green "no upgrade". Then it lists the packages that hold the 65, with the upstream version that fixes each and whether Chainguard Libraries builds that version yet. With Remediated off there's no green, and the legend says to turn it on. A version ending in `-0.cgr.N` is a remediated build, revision N; it doesn't mean every CVE in that version is fixed. The package list needs results from `./kit warm` or `./kit rescan` made after this change; older results show a line asking for a rescan, and results from before the Chainguard column show "–" in it. The column needs `chainctl` signed in when you scan. In the evidence, each dependency CVE is tagged "Chainguard, remediated" or "Chainguard build".
- **In the evidence**, a "Both services" table, Today → this build, with one row for the base images, one for the application dependencies, and a small row for the whole images (the numbers on the slides). Columns: CVEs expected to be exploited worldwide in the next 30 days (the EPSS sum; a measure of how attractive the CVEs are, not a forecast of attacks on the bank), CVEs with a 1% or higher chance of exploit, known exploited, critical or high.
- **Each service card** keeps the two parts of the image apart. **Base image** is everything from the `FROM` image: OS packages, the runtime and its tools; Chainguard Containers changes it. **Application dependencies** is what the Dockerfile adds: the Maven jars or pip packages; Chainguard Libraries and Remediated change it. A package belongs to the part whose image layers it sits in. Each part has its own critical and high, total findings, risk row (expected exploits, CVEs with a 1%+ chance, known exploited, critical or high with a fix out over a year), severity bar and CVE list. The base image row names the base and build-stage images, each linked to its Docker Hub or Chainguard Directory page. The dependencies row names where the libraries came from (Maven Central, PyPI or Chainguard Libraries) and any remediated builds.
- **The CVE lists** show the 25 highest-risk CVEs per part, five at a time: CVSS score, EPSS and severity for each. Only critical and high are colored. Where Debian or Ubuntu rated a CVE for its own package, the severity says so: that's why an exploited OpenSSH CVE shows "Negligible · Debian". Each CVE ID opens its NVD or GitHub advisory, and a **KEV** tag opens CISA's catalog entry. Links open in a new tab. Below the cards, a spotlight shows today's worst finding, which part it's in, and whether this build still has it.
- **How this was scanned**, below the cards: the grype version and command, the vulnerability database's build date, when each data source was captured (NVD, GitHub, Debian, Chainguard, the Chainguard Libraries VEX feed, EPSS, KEV), how packages are split between the parts, and the counting rules. Point at it when someone asks "what scanner is that?"
- **Assume breach** shows what an attacker with code running in each image would find.
- **Run CI** pushes the current combination to a `demo/…` branch and follows the GitHub Actions run. Only one job runs at a time, so Run CI blocks Rebuild until it finishes.

---

## Part 2: Run of show

Each segment has the time, what to **do**, and what to **say**. "Say" lines are written to be read aloud; put them in your own words once you know them.

### 0:00 to 0:05: The hook (slides 1 to 3)

**Do:** Slide 2, then slide 3.

**Say:** "On March 19 this year, a security scanner, the thing banks run to stay safe, became a credential harvester in thousands of pipelines. Five days later a library pulled about 95 million times a month shipped a payload that ran every time Python started. Neither was a CVE. Your scanners were green."

**Ask:** "If this happened at Ledgerstone on a Thursday afternoon, how long until you could say which pipelines ran it, and which secrets they held?"

Let them answer. Don't fill the silence.

### 0:05 to 0:10: What changes for each of you, and the route (slides 4 and 5)

**Do:** Slide 4, "What changes, for each of you". Three columns: CISO (risk), CIO or VP Eng (toil), audit (evidence). Look at whoever owns each column as you read it.

**Say:** "The one CVE in payments-api that attackers are using today goes away. The Trivy week cost a bank like this about 828 engineer-hours; on Chainguard, about 12. And critical image CVEs are fixed in 7 days, against the month PCI allows." Each column says where it's shown live later.

**Do:** Slide 5, the six stations as one table.

**Say:** "Open source gets into the bank at six places. Today every one of them draws from the public internet; Artifactory caches it, but a cache keeps whatever it's served. We're going to change where each piece comes from, not how your engineers work. Each row is a switch in the console."

The original before and after pipeline diagrams are in the appendix, if the room wants them.

### 0:10 to 0:18: What it's worth, ship and prove, how we'd prove it (slides 6 to 9)

**Say (slide 6, what it's worth):** "For a 600-engineer bank, the Trivy week cost about 828 hours of scrambling today, and about 12 on Chainguard. Across a year, the triage and rebuild toil comes to about 28 engineer-years." The slide labels Forrester's 233% ROI as a Containers-only composite; say so out loud.

**Say (slide 7, ship and prove):** Walk the table: the control, what it asks for, and the evidence Chainguard produces. Read the footer: this is evidence that supports the controls, not compliance on its own. **Ask:** "Who on your side assembles this evidence today, and how long does it take each quarter?"

**Do (slide 8, how we'd prove it):** Five tests the bank can run with its own scanner. Each is a differentiator. **Say:** "These are the tests we'd want you to hold us, and anyone else you look at, to." Then ask the question on the slide, to the EB by name: "If we show this on two of your services, who makes the go/no-go?" Write the name down. Don't ask for the POV here.

**Say (slide 9, the first 90 days):** "After a POV, adoption is inventory first and enforce last. Nothing is blocked until your team has seen, in preview, exactly what would change."

> The CISO can leave here with the whole story.

### 0:18 to 0:30: Station 1, base images: Chainguard Containers (slide 11, then live)

**Before, live.**

1. Switch to the console, on **Today**, on the **Current state** tab. Point at **Where the software comes from**: every lane is red. **Say:** "Three ways open source gets into this bank, and all three come from the public internet. Artifactory caches the images and libraries, but a cache keeps whatever upstream serves, and Trivy in CI reports what it finds but never stops a release."
2. **Say:** "This is Ledgerstone today: two services, built and scanned on this laptop a few minutes ago. fraud-scoring has 578 critical and high findings, and the image is 408 MB."
3. In Terminal A, ask today's base image, from Docker Hub, what an attacker would find:

```sh
docker run --rm --entrypoint /bin/sh python:3.12 -c 'echo hi; id; for t in bash curl wget apt-get gcc; do command -v $t; done'
```

It prints `hi`, then `uid=0(root)`, then the path to each tool: bash, curl, wget, apt-get and gcc. **Say:** "Today: a root shell, with tools to download, install and compile. Everything an attacker needs for the next step."

**After, live.**

1. Press **1** (Chainguard Containers) and open **Before and after**. The base images lane turns green; the other two stay red until their stations. **What your team changes** shows only the `FROM` lines.
2. Press **Rebuild and run**. While the drawer runs (about a minute), talk through the diff.
3. When it finishes, point at **What each product removes**: the **Chainguard Containers** bar takes 583 off.

**Say:** "Same code, same scanner, a different base image. fraud-scoring goes from 578 critical and high to 5, and from 408 MB to 34 MB. It runs as a non-root user, with no shell. And the service still answers: here's the live call to /v1/score."

**Then point at payments-api:** "payments-api barely moved: 124 to 114. Look where they are: the 10 that went were in its base image. The other 114 are in its application dependencies, the Maven jars. Hold that thought."

4. In Terminal A, ask Chainguard's image the same question:

```sh
docker run --rm --entrypoint /bin/sh cgr.dev/chainguard/python:latest -c 'echo hi'
```

It fails with `stat /bin/sh: no such file or directory`. **Say:** "Chainguard: there's nothing to run commands in." Let the room read the error.

Both images are already on the laptop after `./kit warm`, so each command takes about a second.

5. Show where it came from. In Terminal A:

```sh
cosign verify --certificate-oidc-issuer-regexp='.*' --certificate-identity-regexp='.*' cgr.dev/chainguard/python:latest | jq
```

```sh
cosign download attestation --platform linux/amd64 --predicate-type https://spdx.dev/Document cgr.dev/chainguard/python:latest | jq -r '.payload' | base64 -d | jq -r '.predicate' | head -40
```

**Say:** "Signed by the build that made it, and the SBOM traces each package to the upstream source it was built from." For a tree of upstream commits, `sourcier` from github.com/chainguard-demo/ynad prints one.

**Ask any vendor** (the line at the bottom of the slide): "When the project ships a fix, how many days until it's in your image, by contract? Do you wait for a distro first?" **Say:** "Nobody can fix a CVE before the open source project does. Most hardened images then wait for Debian or Alpine to package the fix. We have no distro in the middle: once the project ships a fix, our contract gives us 7 days for critical, 14 for the rest, and 1 day if it's on CISA's KEV list."

The SLA clock starts when an upstream fix exists, for every vendor. Chainguard can backport or write a patch as an exception, but don't promise it. For presenters only: DHI commits 7 days for critical and high on paid tiers and none on the free tier; Red Hat Hardened Images has no remediation SLA; Echo's SLA counts business days.

**What it means.** **Say:** "Of the 5 left, 3 are in fraud-scoring's own Python dependencies, gunicorn and Werkzeug, which is Station 2. The other 2 are in SQLite, inside our image, and SQLite hasn't shipped a fix yet. Everything Chainguard ships in the image is covered by its SLA: 7 days for critical, 14 for everything else, counted from when the fix exists."

The image sizes are what the console shows: `docker image inspect` on this laptop's Docker reports the compressed size. `docker images` shows the unpacked sizes, 1.63 GB and 142 MB. If someone quotes the other figure, that's the difference.

**Bank tie-in, FIPS:** `0-cve.com` has FIPS images for both services' runtimes: `jre-fips` and `adoptium-jre-fips` for payments-api, and `python-fips` for fraud-scoring. If FIPS comes up, show one of those in the Chainguard Console.

### 0:30 to 0:46: Station 2, dependencies: Chainguard Libraries, then score to risk (slides 12 and 13, then live)

Lead with Remediated: fixed builds on the release lines the bank already runs, with proof of how each was built, are the strongest differentiator in this station. Don't say "no upgrade": Tomcat moves to a newer patch release on its line. The malware lookup is the backstop, not the headline: on its own it looks like any firewall's blocklist.

**Before, live.** In Terminal A:

```sh
grep -n "pip install\|mvn" fraud-scoring/Dockerfile payments-api/Dockerfile
```

It shows `pip install -r requirements.txt` and two `mvn` lines, with no index or mirror set: on this laptop they go straight to PyPI and Maven Central. **Say:** "At the bank these go through Artifactory, and Artifactory's remotes point at PyPI and Maven Central. A cache keeps what it's served: whatever is uploaded there tonight can be cached and in tomorrow's build."

**After, live, part 1: where the packages come from.**

1. Press **2** (Chainguard Libraries). **What your team changes** shows the key lines: the Maven mirror URL in a new `settings.xml`, the `mvn -s settings.xml` build line, and the Chainguard pip index. The note under them says the line to land: "At a bank, these URLs usually go on the Artifactory or Nexus remotes instead: the platform team changes one remote per ecosystem, and developers change nothing." For the full files, open **Show the evidence**, then **What changes**; the build also gets short-lived credentials as BuildKit secrets.
2. Numbers don't move, and that's the point. **Say:** "Same versions, now from Chainguard instead of straight from Maven Central and PyPI. Most are built from source by Chainguard; the rest are malware-scanned and held for a cooldown before they're served. That doesn't change CVE counts. It changes whether a poisoned upload can reach you." If asked how many: every third-party JAR in payments-api is a Chainguard build; in fraud-scoring, 9 of its 14 Python packages carry Chainguard's SBOM, and the other 5 (certifi, charset-normalizer, idna, MarkupSafe, packaging) don't.
3. In Terminal A, from the repo root:

```sh
ORG=0-cve.com ./libraries-validation/libraries-test-python.sh
chainctl libraries packages malware list --ecosystem PYTHON --package litellm --version 1.82.8
```

**Say:** "That's the LiteLLM version from slide 3, on Chainguard's malware blocklist as publicly confirmed malware. A row back means blocked: the index never serves it. But a blocklist is the last line. The first line is that most packages here are built by us from source; the rest are malware-scanned and held in a cooldown before they're served." The list has about 230 entries across ecosystems; `chainctl libraries packages malware list | head` shows a sample.

Never install a malicious package, on any machine. The malware demo is an index lookup that returns a refusal.

**After, live, part 2: the remediated moment.**

1. Press **3** (Remediated libraries). **What your team changes** adds `pom.xml`. The Spring Boot parent moves from `3.2.12` to `3.2.12-0.cgr.1`, and a short block names Chainguard's remediated builds on the Tomcat, Jackson and Micrometer lines that parent uses: Jackson and Micrometer at the same version, Tomcat at 10.1.55, a newer patch release on its 10.1 line.
2. Press **Rebuild and run**.

**Say:** "payments-api's 114 critical and high findings are in Spring Boot 3.2.12 and the libraries it brings in, like Tomcat and Jackson: pins your change board hasn't moved. Chainguard's builds stay on the release lines you run, with the fixes added. The parent line changes, a few lines name the patched Tomcat, Jackson and Micrometer, and payments-api goes from 114 to 63."

Don't say "all fixed", and don't say "there's no remediated build for that version": 56 of the 63 are in one. 48 are in Tomcat 10.1.55-0.cgr.2, 5 in Jackson 2.15.4-0.cgr.1 and 3 in the Spring Boot 3.2.12-0.cgr.1 modules. Each remediated build fixes the CVEs Chainguard lists for it in its public VEX feed; their other CVEs are fixed upstream only in newer releases. Most of the drop is the Tomcat move from 10.1.33 to 10.1.55: 47 findings go with it, including the KEV, CVE-2025-24813, which upstream fixed in 10.1.35. Chainguard's own fixes take out 9 more, in Tomcat, Jackson and Micrometer. The newer Tomcat also brings a few findings that 10.1.33 didn't have; the console marks them "new in this version". The last 7 are in Spring Framework 6.1.15, which has no remediated build, and grype lists no fix for them. The scanner isn't missing anything: grype reads that feed through its own database, so every fix in it is already off the count. If someone asks, show it:

```sh
grype db providers | grep chainguard-libraries
```

**Ask any vendor:** "When you patch a CVE in a library, can my auditor verify who built it, and from what source?" Other vendors also patch library CVEs (Seal, HeroDevs, Socket for JavaScript); name them only if the customer does. The difference is proof: every Chainguard remediated package carries SLSA L3 provenance and an SBOM, and is signed, so an auditor can check it with cosign, the same open tool used for container images. Scope: critical and high CVEs, generally available for Python and Java and in beta for JavaScript, on up to three patch lines per library: the latest release plus, usually, the newest release of each of the last two major lines. Check the customer's versions before promising a fix on theirs; if none of their versions is a patch line, the account team reviews the case. If the bank runs JFrog Curation or Sonatype Firewall, position Chainguard behind it, not against it.

**What it means, part 1: from score to risk.** On **Before and after**, open **Show the evidence** and point at the "Both services" table, then payments-api's **Application dependencies** row and the spotlight under it.

| Both services | Today | All Chainguard |
|---|---|---|
| CVEs expected to be exploited in 30 days (sum of EPSS) | 11.5 | 0.69 |
| CVEs with a 1%+ chance of exploit | 129 | 10 |
| Known exploited (CISA KEV) | 2 | 0 |
| Critical or high, fix out over a year | 16 | 2 |
| payments-api critical and high | 124 | 63 |

Split by part, from the same scans (both services):

| | Base images | Application dependencies |
|---|---|---|
| Expected exploits in 30 days | 6.9 → 0.02 | 4.6 → 0.67 |
| CVEs with a 1%+ chance | 97 → 0 | 32 → 10 |
| Known exploited (KEV) | 1 → 0 | 1 → 0 |
| Critical or high | 585 → 2 | 117 → 65 |

The base image's known-exploited CVE is the OpenSSH one in fraud-scoring (see the Q&A); the dependencies' one is CVE-2025-24813 in Tomcat. Turning on Libraries alone doesn't change the dependency numbers: it rebuilds the same versions from source, so the same CVEs apply. Remediated is what moves them.

**Say:** "Here's how to read the 63. First, the count: 63 left in payments-api, mostly Tomcat, and they're fixed upstream in newer releases or not fixed yet. Second, the risk. EPSS is the industry's estimate of the chance each CVE gets exploited somewhere in the next 30 days. Add it up across both services: today, expect about 11 of your CVEs to be exploited in the wild this month. On Chainguard, less than one. That's 94% less. 129 CVEs today have a real, 1%-or-higher chance; 10 do on Chainguard. Two are already on CISA's list of CVEs used in real attacks, including CVE-2025-24813, remote code execution in Tomcat; both are gone. And 16 critical and high findings today have had a fix available for over a year. On Chainguard, 2 do, both in gunicorn 21.2.0, a version your team pinned, where the fix is an upgrade."

Say "exploited in the wild", never "you'll be breached": EPSS counts exploitation anywhere, not against the bank, and the sum is an estimate. Round to "about 11" and "less than one" out loud.

**Show, if asked "is that real?":** click **CVE-2025-24813** in payments-api's Today list to open NVD (CVSS 9.8), then its **KEV** tag to open CISA's entry. Then point at **Libraries from** on each side: Maven Central today, Chainguard Libraries in this build.

**Optional, if the room is engaged:** flip **3** off and on. The spotlight says "Still in this build" with Containers and Libraries alone, and "Not in this build" only with Remediated on. **Say:** "Containers didn't fix it, and moving the source didn't fix it. Moving Tomcat to Chainguard's build on your 10.1 line did." The fix itself is upstream's, in 10.1.35, so don't say Chainguard wrote it.

**What it means, part 2: assume breach.** Scroll to "Assume breach" and press **Run the breach check** (about 7 seconds).

**Say:** "Now suppose one of these does get exploited. What does the attacker have to work with? Today, both services run as root, with a shell, curl and wget to download tools, apt-get to install more, and perl. fraud-scoring also has gcc and ssh. On Chainguard: a non-root user, no shell, no download tools, no package manager. fraud-scoring keeps pip, because the Python image ships it. Every check starts a throwaway container with networking off and tries each tool by name. Nothing is downloaded or changed."

**What it means, part 3: policy that's already on.** Read-only:

```sh
chainctl libraries policy binding list --parent 0-cve.com
```

It lists `default-7d-cooldown` in `ENFORCE` mode for Python and Java, the two ecosystems Ledgerstone pulls, and for .NET. JavaScript shows `migrated-cooldown`, which has no cooldown; if someone asks about it, say so. **Say:** "Every library Ledgerstone pulls waits 7 days after an upstream release, and passes the malware gate, before it's served. A new policy your team writes starts in preview, so you see what it would block before it blocks anything."

Never run `policy enable` live on this org: the cooldown is already enforced, and enabling it again in preview mode can change that binding's mode.

**Ask any vendor** (on the risk slide): "This KEV was in the app's libraries, not the OS. Can you fix it there, and prove how?" An image-only vendor can't: Containers alone didn't remove it (flip **3** off to show it). The 1-day KEV SLA covers container images, not libraries, so don't claim it here.

### 0:46 to 0:58: Station 3, CI: Chainguard Actions (slide 14, then live)

The point of this station is that a pinned commit can still be unsafe, not that a tag can move. SHA pinning stops a tag moving for free, and Dependabot or Renovate will keep the pin current with whatever upstream ships. If the story stops at "a tag can move", it sells free SHA pinning.

**Before, live.** In Terminal A, on `main`. Every command here is read-only. Paste one at a time.

```sh
grep -n "uses:" .github/workflows/ci.yml
```

**Say:** "Every step in Ledgerstone's CI is someone else's code, and each one is named by a tag."

```sh
git ls-remote https://github.com/tj-actions/changed-files refs/tags/v47
```

It prints one commit ID and the tag name. **Say:** "A tag is a pointer. Today `v47` points at this commit. You can pin to the SHA so it can't move, and you should. But pinning freezes the code; it doesn't make it safe. Whoever controls that repository, or steals its token, can point the tag somewhere else tonight, and every pipeline that says `@v47` runs the new code on its next build. In March 2025 someone did that to this exact action: they moved its tags to code that dumped pipeline secrets into the build logs. CISA lists it as CVE-2025-30066. This March it happened to trivy-action, which is also in this file. That one is CVE-2026-33634."

Then what that code runs with:

```sh
sed -n '/^permissions:/,/^$/p' .github/workflows/ci.yml
```

```sh
gh secret list --repo giogranda-chainguard/ledgerstone-bank-demo
```

The first prints `contents: read` and `packages: write`. The second lists the four Chainguard pull-token names, never their values. **Say:** "Every job gets a GitHub token that can push images to the bank's registry, and with Libraries on, it also holds these pull tokens. The tj-actions payload read secrets straight out of the runner's memory. A step doesn't have to be handed a secret to steal it."

**After, live.**

1. In the console, press **4** (Chainguard Actions). **What your team changes** adds `ci.yml`: only the `uses:` lines, each pinned to a commit with the tag as a comment, the same lines the App writes in pull request #1.
2. Press **More**, then **Run CI**, now. It takes about 8 minutes; you come back to it at the end of Station 4.
3. In Terminal A:

```sh
chainctl actions discover .
```

**Say:** "Every community action in Ledgerstone's CI has a Chainguard equivalent, at the same version."

4. Switch to GitHub, pull request #1. Open the diff and find the tj-actions line: `tj-actions/changed-files@v47` became `chainguard-actions/tj-actions-changed-files@cc1745b… # v47`.

**Say:** "Same version, but pinned to one exact commit that Chainguard built and checked. Nobody can move that. When upstream changes, Chainguard checks the new code first, and the App opens a pull request like this one for your team to review. Nobody at Ledgerstone wrote this one: the Chainguard App opened it, both services built and passed, and merging it is the whole migration."

#1 stays open: merging it would move `main` off the demo's "before". If the Chainguard App has opened a new migration pull request since, show that one instead, and don't merge it.

5. Open the HARDENING.md for `chainguard-actions/aquasecurity-trivy-action@v0.36.0`: 7 findings, including script injection and environment-file injection. Walk two of them. **Say:** "These are in the upstream code. Pinning that code to a SHA would keep every one of them."

**What it means.** **Say:** "Before: someone else's code, running with your registry token. Pinning it stops the tag moving and keeps the 7 findings. After: the same version, pinned, with the findings fixed, and every upstream change checked before your team is asked to take it. Dependabot would have opened a pull request straight to the malicious commit."

**Ask any vendor:** "How fast do you re-harden after each upstream release, and where's the report of what you fixed?" Chainguard re-verifies each upstream release, re-hardens the whole catalog when a new attack pattern is found, and ships a HARDENING.md with every action. Position it alongside SHA pinning, not instead of it. For presenters only: StepSecurity also sells maintained actions, free for public repos; our internal criteria say they can take up to 30 days to re-harden a new version. Their harden-runner is complementary, and Chainguard has no runtime equivalent, so don't knock it. go/pov-differentiation, Actions tab, has the "security beyond SHA pinning" and "transitive dependency" tests.

### 0:58 to 1:10: Station 4, the coding agent: Chainguard Workspaces and Agent Skills (slide 15, then live)

**Before, live.** In Terminal A, the laptop:

```sh
sh demo/reach.sh
```

It lists what any process on this laptop can reach: SSH keys, cloud and registry credential files, whether `gh` hands out a GitHub token, keys loaded in ssh-agent, and environment variables named like a secret. It prints names and counts only, never a secret. Rehearse it, so you know what your own laptop shows before the room does.

**Say:** "This is what a coding agent on this laptop can reach. So can every package it installs, and every skill it loads. That ran as me, with no special access."

```sh
head -8 .claude/skills/pr-risk-summary/SKILL.md
```

**Say:** "And this is a skill the agent loads. It came from a Slack thread: nobody reviewed it and nobody owns it. This one is harmless, and you can't tell that from the outside."

**After, live: Workspaces.** In Terminal B:

```sh
chainctl develop --parent 0-cve.com
```

That opens, or resumes, a microVM session with this repo in it. Open it once before the demo: the first time, it asks which of your claude.ai connectors the session may use. Press `n` to deselect all, then Enter.

Inside the session:

```sh
sh demo/reach.sh
```

No key or credential files. It still finds a GitHub token and about 5 token-like variables, then quotes the session's own guide: "No credential of any kind is in this guest", "gh's token is a placeholder", and the Claude token "is a placeholder". (Checked December 8: the laptop showed 6, the session 2, both placeholders.)

**Say:** "It found two things, so look at what they are. The platform says it plainly: every token in here is a placeholder. The real ones stay with Chainguard's host, outside the VM, and are added to each request on the way out."

Then show that the agent still works:

```sh
gh api user --jq .login
```

```sh
claude
```

The first prints `giogranda-chainguard`. **Say:** "GitHub answers as me, and Claude Code runs. The agent gets everything it needs, and a bad package or a bad skill in here can steal only a placeholder."

Press Ctrl+] to detach. The session pauses after 10 minutes idle and resumes when you reconnect.

**After, live: Agent Skills.** In Terminal A:

```sh
chainctl skills list --group public/github.com/github/awesome-copilot | head -20
```

```sh
chainctl skills describe skills.cgr.dev/public/github.com/github/awesome-copilot/add-educational-comments:latest
```

```sh
chainctl skills install skills.cgr.dev/public/github.com/github/awesome-copilot/add-educational-comments:latest
```

**Say:** "Instead of a SKILL.md from Slack: about 2,400 hardened skills, each signed and tagged with the upstream commit Chainguard hardened it from. `describe` shows where it came from before the agent ever loads it."

**What it means.** **Say:** "Before: the agent runs where your keys live, following instructions nobody reviewed. After: it runs in a VM with nothing to steal, and loads skills you can trace. Both Workspaces and Skills are in beta. What you saw is the model."

**Ask any vendor:** "Is the real token inside the sandbox? Who reviewed this skill, and is it re-checked when upstream changes?" For skills: no other registry vets and hardens skills; some scan and show results, but none block publishing. Chainguard re-evaluates each skill when upstream changes or a new rule is added. For Workspaces: containers, dev containers and cloud dev environments isolate the agent, but the real token usually sits inside with it. There's no internal Workspaces battlecard yet; check with product marketing before going deeper on named competitors.

**Do:** Back in the console, on **Before and after**, open **Show the evidence** and scroll to "CI on GitHub". The Run CI you started in Station 3 should be done. **Say:** "And that's every switch on, building green in your GitHub."

**Fallback:** play the recording.

### 1:10 to 1:13: Recap (slides 16 and 17)

**Say:** Read "The change" column top to bottom: two `FROM` lines, a settings file and a pom change, one `uses:` line per step, and where the agent runs. "Nothing here asked your engineers to work differently." Then read "What's left" honestly.

**Then the result (slide 17, or the console):** Slide 17 is a screenshot of the console's **Before and after** tab on **All Chainguard**: the headline, the four figures and the map through JFrog Artifactory. If the console is up, show it live instead and skip the slide; keep the slide for when the console misbehaves, time is short, or as the leave-behind. If you rescan and the numbers move, re-capture it: **Before and after**, **All Chainguard**, light mode.

**Then the cost (console, Cost impact tab):** On **All Chainguard**. It opens on critical and high CVEs only, the figure nobody disputes: "On these two services alone, about 3,000 engineering hours back in the first year, around $304K." Then hand it to them: ask for their hours per CVE and loaded hourly rate, and type them into **The customer's numbers**; the figures update as you type. **Which CVEs: All except Negligible** is gauge's own default, about $1.1M; use it only if they ask what else could be counted. Fill in **Annual price** only if pricing has been shared with them.

Keep it apart from slide 6. Slide 6 is the org-wide model for a 600-engineer bank (28 engineer-years); this tab is just the two services on screen, on gauge's model: CVEs × hours per CVE × hourly rate, plus the new CVEs each month. Say which one you're quoting.

**Then the chip:** "Count how many vendors it takes to cover this table." A hardened-image vendor covers the first row, a firewall part of the second, SHA pinning part of the third. One trusted source covers all four. Let the room do the counting.

### 1:13 to 1:30: The next step, then Q&A (slides 18 and 19)

Propose the POV now, with the practitioners who just saw the proof in the room and the sponsor named at 0:14.

**Say:** "The tests from the start of the call are the success criteria. We'd run them on payments-api and fraud-scoring, in your environment, with your scanner, preview first. Can we spend 30 minutes this week writing those criteria with your team?" The goal of this meeting is that scoping session, not a signed POV.

After the call, send the follow-up with the criteria drafted from go/pov-differentiation, and log the POV scoping step in the S2 tab. Then take questions. Leave the story page and console links with the team.

---

## Part 3: The 60-minute cut

| Segment | 90 min | 60 min | What to drop |
|---|---:|---:|---|
| Hook, each of you, route | 10 | 7 | Skip the route table; the stations show it live |
| Worth, ship and prove, how we'd prove it, 90 days | 8 | 6 | Skip the 90-day slide. Never skip "how we'd prove it" or its go/no-go question |
| Containers | 12 | 8 | Skip the rebuild: flip **1** and show the saved numbers. Keep the two `docker run` commands and `cosign verify` |
| Libraries and risk | 16 | 10 | Skip the test script, the switch-flipping and the policy list; keep remediated, the malware lookup, risk and breach |
| Actions | 12 | 8 | Skip `discover` and Run CI; keep the tag check, the secrets, the HARDENING.md and PR #1 |
| Workspaces and Skills | 12 | 9 | Skip `describe`, and open the session before the demo so it attaches at once |
| Recap | 3 | 2 | |
| Next step and Q&A | 17 | 10 | |

In every cut, keep each station's "Ask any vendor" line. It's 10 seconds, and it's what keeps a competitor from saying "we do that too".

---

## Part 4: If something goes wrong

| What happens | What to do |
|---|---|
| A rebuild hangs or fails | Say "let's look at the last build" and flip the switch: the saved results show at once. Check the drawer's log afterwards |
| A Libraries build fails with HTTP 500 | The kit retries once by itself. If it fails again, use the saved results |
| The console shows "Lost the connection to ./kit up" | Ctrl-C the terminal, `./kit up`, open the new link. Results and switch positions are kept |
| The page says "missing or wrong session key" | You opened an old link. Use the one the current `./kit up` printed |
| `chainctl` says the session expired | `chainctl auth login` (opens a browser). Do it off-screen if you can |
| Run CI fails at the Libraries step | The repo secrets expired. Show the earlier passing run, and run `./kit ci-secrets` after the demo |
| Run CI says another job is running | A rebuild is still going. Wait for the drawer, then press it again |
| `chainctl develop` hangs | Play the recording |
| `chainctl develop` opens a new session instead of resuming | The old one was deleted after 5 days idle. Answer the connector question with `n`, run `git pull` inside, and carry on |
| The session says "your answers were not kept" for connectors | After the demo: `chainctl develop creds SESSION --parent 0-cve.com --source claude-connectors=off` |
| After detaching, the terminal says it "keeps serving from this terminal" | You picked "keep running". Press Ctrl-C. Next time use Ctrl+], `d`, Enter |
| `gh` in the session refuses a repo | Its message names the fix, usually installing the chainguard-develop App on the repo's owner. Read it out, and use the recording |
| Any command hangs for 20 seconds | Move on to the console, which shows the same evidence |

---

## Part 5: After the demo

1. In the console, press **More**, **Stop services**, then **Today**. Or from a terminal: `docker rm -f kit-payments-api kit-fraud-scoring`.
2. Delete the CI secrets:

```sh
gh secret delete CHAINGUARD_JAVA_IDENTITY_ID --repo giogranda-chainguard/ledgerstone-bank-demo
gh secret delete CHAINGUARD_JAVA_TOKEN       --repo giogranda-chainguard/ledgerstone-bank-demo
gh secret delete CHAINGUARD_PYTHON_IDENTITY_ID --repo giogranda-chainguard/ledgerstone-bank-demo
gh secret delete CHAINGUARD_PYTHON_TOKEN     --repo giogranda-chainguard/ledgerstone-bank-demo
```

3. Detach the Workspaces session if it's still attached (Ctrl+], `d`, Enter). It pauses by itself and is deleted after 5 days idle. To delete it now: `chainctl develop list --parent 0-cve.com` for its name, then `chainctl develop delete NAME --parent 0-cve.com`.
4. Ctrl-C `./kit up`.

Don't merge any pull request the Chainguard App opens on this repo (`main` is the demo's "before"), and don't merge anything from the `demo/…` branches that Run CI pushed; each Run CI overwrites its own branch.

---

## Part 6: Questions to expect

**"Why are there still 63 critical and high in payments-api?"** They're in the versions the bank pinned. 56 are in Chainguard remediated builds of Tomcat, Jackson and Spring Boot. Each build fixes the CVEs Chainguard lists for it in its public VEX feed; the rest are fixed upstream only in newer releases. The other 7 are in Spring Framework 6.1.15, which has no remediated build, and grype lists no fix for them, so the next step there is the bank's upgrade plan (next question). **Say:** "These 63 are in the versions you pinned. Our remediated builds fix the CVEs we list for those versions; the rest are fixed upstream only in newer releases, or not yet on your line. None of them is on CISA's exploited list." None of the 63 is on CISA's KEV list, and none has an EPSS above 1.5%.

**"You fixed 51. Why not the rest on the version I'm on? I don't want to upgrade."** Be straight: Chainguard doesn't patch every version. For each library it keeps up to three patch lines fixed, the latest release plus the newest release of older major lines, and every critical and high fix lands there. Most of the 51 came from moving Tomcat from 10.1.33 to Chainguard's 10.1.55 build, a newer patch release on the same line: 47 findings went with it. 9 are fixes Chainguard added to its builds. The newer Tomcat brought a few findings of its own, which is why those add up to more than 51. The 63 left, by group: 48 are in Tomcat, fixed upstream in 10.1.63, later on the same 10.1 line; 5 are in Jackson, fixed upstream on 2.18; 7 are in Spring Framework and 3 in Spring Boot, where grype lists no fix. **Say:** "We don't patch every version. For each library we keep a few patch lines fixed: the latest release, plus the newest release of older major lines, and every critical and high fix lands there. So the move is to the patch line for the major line you're on, which is usually far less work than jumping to latest. I won't promise it's free of breaking changes, so test it. If there's a version you're truly blocked on, your account team reviews that case." Don't promise a fix on a specific version, and don't name patch-line versions until they're confirmed: the kit's pins aren't yet. Don't offer one-off patch requests.

**"Does grype even know about Chainguard's fixes?"** Yes. Grype 0.100 and later reads Chainguard's public Libraries VEX feed (libraries.cgr.dev/openvex/v1) through its own database: `grype db providers` lists `chainguard-libraries`. Passing the feed's documents to grype with `--vex` changes nothing here, because they're already applied. `./kit doctor` checks that the database has the feed and is under 3 days old. Trivy needs the feed added as a VEX repository first.

**"Is payments-api actually exploitable through CVE-2025-24813?"** Probably not. The attack needs Tomcat's default servlet to accept writes, and Spring Boot doesn't register that servlet by default. The point is that the scanner, the auditors and CISA all flag it, and someone has to patch it or prove it can't be reached, every time. Don't claim a live exploit.

**"fraud-scoring shows a known-exploited CVE today. Which one?"** CVE-2026-123158, in the OpenSSH client. It affects musl-based systems; Debian rates it Negligible. The console leaves it out of the spotlight on purpose. It's a good example of the triage a flagged but inapplicable CVE still costs.

**"Why does the Chainguard Python image still have pip?"** The `python:latest` runtime image ships it, and the breach check shows it rather than hiding it. pip with no shell, no download tools and no network tools is still a much smaller foothold than today's image. If the account needs it gone, ask the Chainguard product team what they recommend; don't improvise an answer.

**"Where do EPSS and KEV come from?"** EPSS is FIRST's model of the chance a CVE is exploited in the next 30 days. KEV is CISA's catalog of CVEs exploited in real attacks. Grype ships both in its database, so the numbers here are from the same scan, not looked up separately.

**"How can you add up probabilities?"** Each CVE's EPSS is its chance of being exploited somewhere in the next 30 days. The sum is how many of them to expect to see exploited: if 10 CVEs each have a 10% chance, expect about one. It treats the CVEs as independent, so it's an estimate, and it measures exploitation in the wild, not against the bank. The kit counts each CVE once per image, even when several packages carry it. The comparison is what matters: same scanner, same model, same day, about 10 → about half of one.

**"Can you show a live exploit?"** Not from this kit. If the account needs one, ask Chainguard's security research team for an approved demo, run it in an isolated lab, and tell the bank's security team in advance.

**"Do we have to use the Chainguard App?"** No. The hardened actions work by changing `uses:` lines by hand; the App just opens and maintains that pull request for you across repositories. On a private repo, the App needs its GitHub account linked to the Chainguard org.

**"Are Workspaces and Skills generally available?"** Both are in beta. Say so.

**"Was Ledgerstone's tj-actions version compromised?"** No. The March 2025 attack moved tags up to v45.0.7, and the fix shipped in v46.0.1; Ledgerstone uses v47. The point is the reference: `@v47` is a tag, the same kind of reference the attack moved. CISA lists it as CVE-2025-30066.

**"Inside the session, reach.sh still finds a token. Isn't that a credential?"** No. Chainguard's guide in the session says no credential of any kind is in the guest: the `gh` token and the Claude token are placeholders, and the host adds the real credential to each request outside the VM. A process that copies the placeholder out of the VM gets nothing it can use elsewhere.

**"What can the session's Chainguard identity do?"** By default, `chainctl` in the session acts as you, through a delegation from your laptop that works only while you're attached. To show a narrower setup, turn it off from the session's Credentials screen (Ctrl+], then Credentials), or with `chainctl develop creds SESSION --revoke chainguard`.

**"What does reach.sh actually do?"** It checks whether credential files exist, whether `gh` will hand out a token, whether ssh-agent holds keys, and how many environment variables are named like a secret. It prints names and counts only, and never prints, copies or sends a secret.

**"How do you secure developer machines?"** We don't, and don't claim to: laptops stay with the bank's endpoint team. What changes is what runs where the keys are. **Say:** "The coding agent, and every package and skill it pulls in, runs in a Workspaces VM. The real tokens stay outside it, so anything malicious that gets in finds placeholders. Your endpoint controls still cover the laptop." Don't offer to assess their endpoint setup.

**"Where does the code come from, then?"** **Say:** "It's yours: written by your engineers and their agents, reviewed in your pull requests, built in your CI. We change the open source it depends on, in Stations 1 to 3, and where the agent that helps write it runs, in Station 4. Code review stays with you."
