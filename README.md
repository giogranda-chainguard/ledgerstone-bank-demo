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
- `RUNBOOK.md` is the minute-by-minute script for the 45 to 60 minute demo.
- `CHECKLIST.md` lists everything to set up and verify the day before.

Ledgerstone Bank is fictional. The vulnerabilities, findings and attack history shown in the demo are real and captured from live tools.
