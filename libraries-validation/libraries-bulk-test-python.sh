#!/usr/bin/env bash
#
# libraries-bulk-test-python.sh
# Wrapper for libraries-bulk-test-python.py: acquires Chainguard credentials
# (reusing any already in the environment), then runs the bulk test.
#
# Sample size / behavior can be tuned via env vars, e.g.:
#   N_COMMON=400 N_UNCOMMON=400 N_MALWARE=200 COOLDOWN_DAYS=7 ./libraries-bulk-test-python.sh
#
set -u

ORG="${ORG:-fakecorp.meme}"
TTL="${TTL:-4h}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Console-API token for the malware blocklist endpoint.
CG_CONSOLE_TOKEN="$(chainctl auth token 2>/dev/null)"
if [ -z "$CG_CONSOLE_TOKEN" ]; then
  echo "ERROR: no Chainguard session. Run 'chainctl auth login' and retry." >&2
  exit 1
fi

# Registry pull-token: reuse if already exported, else mint one.
if [ -n "${CHAINGUARD_PYTHON_TOKEN:-}" ] && [ -n "${CHAINGUARD_PYTHON_IDENTITY_ID:-}" ]; then
  echo "Reusing existing pull-token from environment." >&2
else
  echo "Minting a new python pull-token (ttl=$TTL)..." >&2
  eval "$(chainctl auth pull-token --parent="$ORG" --repository=python --ttl="$TTL" --output env 2>/dev/null)"
fi
if [ -z "${CHAINGUARD_PYTHON_TOKEN:-}" ] || [ -z "${CHAINGUARD_PYTHON_IDENTITY_ID:-}" ]; then
  echo "ERROR: could not obtain a python pull-token for parent '$ORG'." >&2
  exit 1
fi

export ORG
export CG_CONSOLE_TOKEN
export CG_PULL_USER="$CHAINGUARD_PYTHON_IDENTITY_ID"
export CG_PULL_PASS="$CHAINGUARD_PYTHON_TOKEN"

python3 "$SCRIPT_DIR/libraries-bulk-test-python.py"
rc=$?

# Render the newest run as a self-contained HTML report too.
python3 "$SCRIPT_DIR/libraries-report-html.py" || true

exit $rc
