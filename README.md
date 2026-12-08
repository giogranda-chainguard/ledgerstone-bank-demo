# Ledgerstone Bank: the same change, two supply chains

A demo repository for a fictional regional commercial bank. It has two services:

- `payments-api`: Spring Boot wire and ACH API (Java 21, Maven)
- `fraud-scoring`: Flask scoring service (Python)

The two branches hold the same code. The only difference is where each piece of open source comes from.

| Station | `main` (today) | `after` (Chainguard) |
|---|---|---|
| Base images | `python:3.12`, `eclipse-temurin:21-jre`, `maven:3.9-eclipse-temurin-21` from Docker Hub | `cgr.dev/chainguard/python`, `jre`, `maven` |
| Dependencies | PyPI and Maven Central, live | Chainguard Repository (`libraries.cgr.dev`), same pins |
| CI actions | `actions/*`, `docker/*`, `aquasecurity/trivy-action`, `tj-actions/changed-files` | `chainguard-actions/*` drop-ins, same inputs |
| Agent skills | A skill copied from Slack into `.claude/skills/` | Installed from `skills.cgr.dev`, signed and hardened |
| Coding agent | Runs on the laptop with its credentials | Runs in a Chainguard Workspaces session |

Compare the two branches to see the whole migration as one diff:

```sh
git diff main after --stat
```

## Demo tooling

- `demo/capture.py` runs the real scanners and writes `demo/results.json` for the before/after console.
- `demo/pull-tokens.sh` mints Chainguard Libraries pull tokens for the `after` builds.
- `RUNBOOK.md` is the presenter guide for a 90-minute demo, with a 60-minute cut: setup, the minute-by-minute run of show with a live before and after for each product, talk tracks, recovery, cleanup and Q&A.
- `demo/reach.sh` shows what any process can reach: credential files, a `gh` token, ssh-agent keys and secret-named variables. Run it on the laptop, then inside a Workspaces session. It prints names and counts only.
- `CHECKLIST.md` lists everything to set up and verify the day before.

Ledgerstone Bank is fictional. The vulnerabilities, findings and attack history shown in the demo are real and captured from live tools.

## The demo kit: switch products on and off, rebuild live

`./kit up` starts a local console on `127.0.0.1`. It has one switch per Chainguard product. **Rebuild and run** builds both services for the current switch positions, scans them with grype, starts them, and calls their endpoints. **Run CI** pushes the same combination to a `demo/…` branch and follows the GitHub Actions run.

| Switch | What it changes |
|---|---|
| Chainguard Containers | `FROM` lines in both Dockerfiles |
| Chainguard Libraries | Maven `settings.xml`, the pip index, build secrets, and CI credentials |
| Remediated libraries | Adds the `java-remediated` and `python-remediated` indexes, and moves the Spring Boot parent to its remediated build |
| Chainguard Actions | Every `uses:` line in CI, plus `.chainguard/actions.yaml` |

With every switch off, the generated files are exactly the files on this branch, so the diff the console shows is the change a team would make. `demo/kit/compose.py` holds those rules.

Each service card also counts findings by exploit evidence, from the same grype scan: known exploited (CISA KEV), likely exploited (EPSS of 10% or more), and the highest EPSS. Under each card, a spotlight shows today's worst finding, and whether it is still in the current build. Distro ratings of Low or Negligible are left out of the spotlight. **Run the breach check**, under "Assume breach", shows what an attacker who got code running would find in each image: the user it runs as, plus a shell, download tools, package managers, compilers and ssh. For each tool, it starts a throwaway container with networking off and runs that tool by name, so it works on images without a shell.

### Set up for your own account

1. Fork or copy this repo, then edit `kit.ini`: customer name, your Chainguard org, and your GitHub repo.
2. `./kit doctor` checks docker, grype, chainctl, git, gh, your sign-ins, and the Libraries entitlements.
3. `./kit warm` builds and scans every combination once, about 10 to 15 minutes. Do this before the demo: the first fetch of an artifact through Libraries can be slow or fail once, and later rebuilds come from the cache.
4. Optional, for **Run CI** with Libraries on: `./kit ci-secrets` stores short-lived pull tokens as repo secrets. It asks first. Delete the secrets after the demo.
5. `./kit up`, then open the URL it prints.

### Safety

- The console listens on 127.0.0.1 only, and it rejects requests without the session key printed at start-up or with any other Host header. So another web page can't drive it.
- It runs a fixed set of commands. Pull tokens are minted with `chainctl`, kept in memory, passed to builds as BuildKit secrets, and redacted from every log line the browser sees.
- Run CI only pushes `demo/…` branches, with `--force-with-lease`.
- The breach check only starts each tool with `--version`, with `--network none` and `--rm`. It never downloads, installs or changes anything.
- State and results live in `.kit/`, which git ignores.
