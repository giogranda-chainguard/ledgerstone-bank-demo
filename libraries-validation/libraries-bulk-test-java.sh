#!/usr/bin/env bash
#
# libraries-bulk-test-java.sh
# Acquire Chainguard credentials (reusing any already in the environment) and run
# the Java/Maven bulk validation. Tune the sample via env vars, e.g.:
#   N_COMMON=100 N_UNCOMMON=400 N_MALWARE=200 ./libraries-bulk-test-java.sh
#
set -u

ORG="${ORG:-fakecorp.meme}"
TTL="${TTL:-4h}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

CG_CONSOLE_TOKEN="$(chainctl auth token 2>/dev/null)"
if [ -z "$CG_CONSOLE_TOKEN" ]; then
  echo "ERROR: no Chainguard session. Run 'chainctl auth login' and retry." >&2
  exit 1
fi

if [ -n "${CHAINGUARD_JAVA_TOKEN:-}" ] && [ -n "${CHAINGUARD_JAVA_IDENTITY_ID:-}" ]; then
  echo "Reusing existing pull-token from environment." >&2
else
  echo "Minting a new java pull-token (ttl=$TTL)..." >&2
  eval "$(chainctl auth pull-token --parent="$ORG" --repository=java --ttl="$TTL" --output env 2>/dev/null)"
fi
if [ -z "${CHAINGUARD_JAVA_TOKEN:-}" ] || [ -z "${CHAINGUARD_JAVA_IDENTITY_ID:-}" ]; then
  echo "ERROR: could not obtain a java pull-token for parent '$ORG'." >&2
  exit 1
fi

export ORG CG_CONSOLE_TOKEN
export CG_PULL_USER="$CHAINGUARD_JAVA_IDENTITY_ID"
export CG_PULL_PASS="$CHAINGUARD_JAVA_TOKEN"

python3 "$SCRIPT_DIR/libraries-bulk-test-java.py"
rc=$?
python3 "$SCRIPT_DIR/libraries-report-html.py" "$(ls -t "$SCRIPT_DIR"/reports/libraries-bulk-java-*.csv | head -1)" || true
exit $rc
