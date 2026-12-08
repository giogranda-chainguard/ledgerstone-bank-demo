# Run of show: Ledgerstone Bank before and after (60 minutes, with a 45-minute cut)

Audience: a CISO who may leave early, plus AppSec and platform engineers who stay.
So the business case comes first, in the first 14 minutes, and the live demo follows.

Screens to have open, in this order:

1. The slide deck (Chainguard template)
2. The before/after console: `demo/index.html`, or its published link
3. Terminal A, "laptop": in this repo on `main`
4. Terminal B, "Chainguard": in this repo, ready for `chainctl develop`
5. GitHub: `brumef2g2/ledgerstone-bank-demo`, with the Chainguard App's migration PR (#4) open in a tab
6. The fallback screen recording of the Workspaces segment

For the switch-by-switch version of stations 1 and 2, run `./kit up` and use its console instead of the static one (see README, "The demo kit"). Run `./kit warm` the day before.

Every live step has a fallback. If a command hangs for more than 20 seconds, switch to the console page, which shows the same evidence from the capture run.

## 0:00 to 0:05: Hook, the Trivy week (slides)

Say: "On March 19 this year, a security scanner, the thing banks run to stay safe, became a credential harvester in thousands of pipelines. Five days later a library pulled about 95 million times a month shipped a payload that ran every time Python started. Neither was a CVE. Your scanners were green."

Then ask: "If this happened at Ledgerstone on a Thursday afternoon, how long until you could say which pipelines ran it, and which secrets they held?"

## 0:05 to 0:10: The route (slides, or the story page)

Show the six stations. Make one point: open source gets into the bank at six places, and today each one draws from an unverified source. Then: "We're going to change where each piece comes from, not how your engineers work."

## 0:10 to 0:14: What it's worth, and how we'd prove it (slides)

The overhead model and the 90-day plan headline. The point to land: the POV is preview-first, and nothing is enforced until the team has seen what would change.

> The CISO can leave here with the whole story.

## 0:14 to 0:22: Station 1, base images (live)

Terminal A:

```sh
docker images --format '{{.Repository}}:{{.Tag}}  {{.Size}}' | grep -E 'python|temurin|chainguard'
grype python:3.12 --only-fixed -q | head -15
grype cgr.dev/chainguard/python:latest -q
docker run --rm --entrypoint /bin/sh cgr.dev/chainguard/python:latest -c 'echo hi'   # fails: no shell
```

Console: Base images. Use presenter reveal and press space to show the Chainguard side.

Say: "Same day, same scanner. The 3 left on the Chainguard side are medium and lower with no upstream fix yet, and they're covered by a 7-day SLA for critical and 14 days for everything else."

Bank tie-in: FIPS. `fakecorp.meme` has no FIPS JRE; show `adoptium-jdk-fips` or `custom-python-fips` in the Console instead.

Fallback: the console's Base images station.

## 0:22 to 0:30: Station 2, dependencies (live)

Terminal A, from the Libraries validation scripts repo:

```sh
ORG=fakecorp.meme ./libraries-test-python.sh
chainctl libraries packages malware list | head
```

Console: Dependencies.

Say: "payments-api's 94 critical and high findings aren't in the OS. They're in Spring Boot 3.2.12 and Tomcat 10.1.33, pins your change board hasn't moved. CVE-2025-24813 is a remote code execution bug in that exact Tomcat."

Then the remediated moment (checked December 7): Spring Boot's parent has a remediated build, `spring-boot-starter-parent 3.2.12-0.cgr.1`. In the kit console, turn on **Remediated libraries** and show the one-line pom diff. Grype then reports payments-api at **52** critical and high, down from 94, not zero. Most of the rest are in Tomcat 10.1.55, which the remediated parent moves to, plus Jackson 2.15.4. Grype doesn't read Chainguard's VEX for remediated builds, so it still flags `spring-boot 3.2.12-0.cgr.1` itself. Say "about half, with the same version line", never "all fixed". `tomcat-embed-core 10.1.33-0.cgr.2` and `werkzeug 2.3.7+cgr.3` also exist, if anyone asks about a single pin.

Then move from score to risk (checked December 7). Each card's second row counts findings by exploit evidence, not severity: known exploited (on CISA's KEV list), likely exploited (EPSS of 10% or more), and the highest EPSS. payments-api today: **1** known exploited, **7** likely exploited, highest EPSS 99.9%. All Chainguard: **0**, **0**, 2.4%. Point to the spotlight under payments-api: CVE-2025-24813, which CISA listed on April 1, 2025, with a fix deadline of April 22. Flip the switches one at a time: it stays with Containers or Libraries alone, and only goes when **Remediated libraries** is on.

Say: "52 sounds like half the problem. Look at what's left: nothing on CISA's list and nothing above a 3% chance of exploitation. The one being used in real attacks is gone."

Two honest caveats, in case a practitioner asks:

- CVE-2025-24813 needs Tomcat's default servlet to accept writes, and Spring Boot doesn't register that servlet by default, so this app is probably not exploitable through it. Don't claim it is. The point is that the scanner, the auditors and CISA all flag it, and someone has to patch it or prove it can't be reached, every time.
- fraud-scoring today shows 1 known exploited: an OpenSSH bug that affects musl-based systems. Debian rates it Negligible, and the image only has the client. The console leaves it out of the spotlight. If asked, it's a good example of the triage work a flagged-but-inapplicable CVE still creates.

Assume breach (2 minutes). Press **Run the breach check** under "Assume breach". Say: "Suppose one of these does get exploited. What does the attacker have to work with?" Today, both services run as root with a shell, curl, wget, apt-get and perl; fraud-scoring also has gcc and ssh. Chainguard: non-root, no shell, no download tools; fraud-scoring keeps pip, because the Python image ships it. Each check starts a throwaway container with networking off and tries each tool by name; nothing is downloaded or changed.

Policy moment:

```sh
chainctl libraries policy enable ledgerstone-cooldown --ecosystem=PYTHON --mode=PREVIEW
```

Say: "Preview mode shows what would have been blocked over the last 30 days, before anything is enforced."

Never install a malicious package, on any machine. The malware demo is an index lookup that returns a refusal.

## 0:30 to 0:38: Station 3, CI actions (live)

GitHub: open the pre-staged pull request from the Chainguard App, [#4](https://github.com/brumef2g2/ledgerstone-bank-demo/pull/4). Don't merge it. Show:

1. The description's table, one row per action with its Chainguard equivalent, and the diff: only `uses:` lines changed, each pinned to a commit SHA
2. The checks on the PR: both services build with the hardened actions, because a CI change rebuilds both
3. The HARDENING.md report for `chainguard-actions/aquasecurity-trivy-action@v0.36.0`: 7 findings, including script injection and environment-file injection
4. Settings > Actions > General: `chainguard-actions/*` in the allowed list

Console: CI actions.

Live, in Terminal A (read-only; it uses your `gh` token to read the workflows):

```sh
chainctl actions discover .
```

Checked December 7: all 7 actions in `ci.yml` have a Chainguard equivalent at the same version. `fakecorp.meme` has had an Actions entitlement since December 7.

Say: "Five of these seven had nothing to fix at this version. That's still the point: the next upstream release, or a retag like Trivy's, gets checked before it reaches your pipeline. Dependabot would have opened a PR straight to the malicious commit."

## 0:38 to 0:48: Station 4, agents and skills (live)

Terminal A, the laptop. This shows filenames only; never print a token on screen:

```sh
ls ~/.ssh ~/.aws 2>/dev/null
gh auth status
cat .claude/skills/pr-risk-summary/SKILL.md | head -8
```

Say: "A coding agent here reads all of this, and so does every package it installs. And this skill came from a Slack thread."

Terminal B, Chainguard:

```sh
chainctl develop            # opens the microVM session with this repo synced
ls ~/.ssh ~/.aws 2>/dev/null; env | grep -ciE 'token|secret|key'
gh auth status              # still works: the credential is added outside the VM
claude                      # Claude Code, ready in the session
```

Then the skills:

```sh
chainctl skills list --group public/github.com/github/awesome-copilot | head -20
chainctl skills describe skills.cgr.dev/public/github.com/github/awesome-copilot/add-educational-comments:latest
chainctl skills install skills.cgr.dev/public/github.com/github/awesome-copilot/add-educational-comments:latest
```

The hardened public catalog is at `skills.cgr.dev/public/…`, about 2,400 skills, namespaced by upstream source (checked December 7). The older `skills.cgr.dev/chainguard/…` paths return nothing or Forbidden. `describe` shows the upstream repo and the exact commit Chainguard hardened from. `fakecorp.meme` also has a Skills entitlement for its private registry, at `skills.cgr.dev/fakecorp.meme/`. Pushing to it needs `chainctl skills accept-terms --group fakecorp.meme` first.

Say: "Both are in beta. What you saw is the model: the agent gets the repo and the tools, not your keys."

Fallback: play the recording.

## 0:48 to 0:53: Ship and prove (slides)

Map the evidence to the bank's obligations: PCI DSS 4.0 6.3.2 (component inventory) and 6.3.3 (critical patches within a month), NYDFS Part 500 (application security, vulnerability management, asset inventory), FFIEC and OCC third-party risk, and SOX change-management evidence. Frame it as evidence that supports those controls, never as "compliant".

## 0:53 to 1:00: The 90-day plan, POV ask, Q&A (slides)

The ask: a 30-day POV on two services. Libraries policies start in preview, Actions comes through the Chainguard App, and the top 5 images go first.

---

## The 45-minute cut

| Segment | 60 min | 45 min |
|---|---:|---:|
| Hook + route | 10 | 7 |
| Worth + plan headline | 4 | 3 |
| Base images | 8 | 6 |
| Dependencies | 8 | 6 |
| CI actions | 8 | 6 |
| Agents and skills | 10 | 8 |
| Ship and prove | 5 | 3 |
| Plan, ask, Q&A | 7 | 6 |

In the 45-minute cut, skip the `grype` runs in Station 1: show the console and only the "no shell" command.
