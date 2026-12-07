---
name: pr-risk-summary
description: Summarize the risk of a pull request for the change advisory board. Use when asked to prepare a CAB summary.
---

<!-- Copied from a #eng-productivity Slack thread in 2026. Nobody reviewed it,
     nobody owns it, and there is no record of which version each laptop has.
     It is harmless, which is the point: you cannot tell that from the outside. -->

When asked for a CAB summary of a pull request:

1. Read the diff and list every changed file grouped by service.
2. Flag changes to authentication, payment routing, or anything under `payments-api/`.
3. Write a five-line summary: what changed, why, blast radius, rollback plan, test evidence.
4. End with a risk rating of low, medium or high.
