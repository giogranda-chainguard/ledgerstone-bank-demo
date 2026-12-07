#!/usr/bin/env bash
# Mint short-lived Chainguard Libraries pull tokens for the `after` image builds.
# Usage:  export ORG=fakecorp.meme; source demo/pull-tokens.sh
: "${ORG:?export ORG first, for example ORG=fakecorp.meme}"
TTL="${TTL:-8h}"
eval "$(chainctl auth pull-token --parent="$ORG" --repository=python --ttl="$TTL" --output env)"
eval "$(chainctl auth pull-token --parent="$ORG" --repository=java --ttl="$TTL" --output env)"
if [ -z "${CHAINGUARD_PYTHON_TOKEN:-}" ] || [ -z "${CHAINGUARD_JAVA_TOKEN:-}" ]; then
  echo "Could not mint pull tokens for $ORG. Is chainctl logged in, and is the org entitled to Libraries?" >&2
  return 1 2>/dev/null || exit 1
fi
echo "Python and Java Libraries pull tokens ready for $ORG (ttl $TTL)." >&2
