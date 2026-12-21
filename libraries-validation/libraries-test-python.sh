#!/usr/bin/env bash
#
# libraries-test-python.sh
# Validate Chainguard Libraries (PYTHON) for a prospect demo:
#   Test 1 — Upstream fallback works for packages Chainguard has not built in-house.
#   Test 2 — Packages/versions on the malware blocklist CANNOT be pulled.
#
# Produces a shareable Markdown report under ./reports/.
# See README.md for behavior and usage.
#
set -u

# ------------------------------------------------------------------ config ----
ORG="${ORG:-fakecorp.meme}"
ECOSYSTEM="python"                       # registry path segment
REGISTRY="libraries.cgr.dev"
CONSOLE_API="https://console-api.enforce.dev"
TTL="${TTL:-4h}"

# pull-token exports these env var names for the python repository
ID_VAR="CHAINGUARD_PYTHON_IDENTITY_ID"
TOKEN_VAR="CHAINGUARD_PYTHON_TOKEN"

# value the malware blocklist endpoint expects for this ecosystem (case-insensitive)
BLOCKLIST_ECO="pypi"

# Test targets ------------------------------------------------------------------
# A legit, popular package Chainguard has NOT built in-house (should fall back to upstream).
UPSTREAM_PKG="${UPSTREAM_PKG:-tenacity}"
# Known malware entries, "package:version".
#   bbot 3.0.0.6rc0  -> legit package, single malicious version (demonstrates version filtering)
#   tennacity 1.2.2  -> typosquat, whole package blocked (demonstrates package-level block)
MALWARE_TARGETS=("bbot:3.0.0.6rc0" "tennacity:1.2.2")

# ------------------------------------------------------------------ output ----
TS="$(date +%Y%m%d-%H%M%S)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTDIR="${SCRIPT_DIR}/reports"
mkdir -p "$OUTDIR"
REPORT="${OUTDIR}/libraries-test-${ECOSYSTEM}-${TS}.md"

PASS=0; FAIL=0
say(){ printf '%s\n' "$*" | tee -a "$REPORT"; }

# ------------------------------------------------------------------ auth -------
# Console-API token drives the malware blocklist endpoint.
CTOK="$(chainctl auth token 2>/dev/null)"
if [ -z "$CTOK" ]; then
  echo "ERROR: no Chainguard session. Run 'chainctl auth login' and retry." >&2
  exit 1
fi

# Pull-token (identity + token) for the registry.
# Reuse one already exported in the environment before minting a fresh one.
if [ -n "${!TOKEN_VAR:-}" ] && [ -n "${!ID_VAR:-}" ]; then
  TOKEN_SOURCE="reused from environment (\$$TOKEN_VAR)"
else
  eval "$(chainctl auth pull-token --parent="$ORG" --repository="$ECOSYSTEM" --ttl="$TTL" --output env 2>/dev/null)"
  TOKEN_SOURCE="minted new pull-token (ttl=$TTL)"
fi
U="${!ID_VAR:-}"; P="${!TOKEN_VAR:-}"
if [ -z "$U" ] || [ -z "$P" ]; then
  echo "ERROR: could not obtain a $ECOSYSTEM pull-token for parent '$ORG'." >&2
  exit 1
fi

# ------------------------------------------------------------------ header -----
: > "$REPORT"
say "# Chainguard Libraries validation — Python"
say ""
say "| Field | Value |"
say "|---|---|"
say "| Date | $(date '+%Y-%m-%d %H:%M:%S %Z') |"
say "| Organization | \`$ORG\` |"
say "| Registry | \`https://$REGISTRY/$ECOSYSTEM/\` |"
say "| Entitlement policy | \`chainguard_and_upstream\` |"
say "| Pull-token identity | \`$U\` |"
say "| Token source | $TOKEN_SOURCE |"
say ""
say "Two behaviors are validated below: **(1)** upstream fallback for packages Chainguard"
say "has not yet built in-house, and **(2)** that known-malicious packages on Chainguard's"
say "malware blocklist cannot be pulled."
say ""

# =============================================================== TEST 1 ========
say "---"
say ""
say "## Test 1 — Upstream fallback"
say ""
say "**Goal:** a package Chainguard has not built in-house still resolves and installs,"
say "served transparently from the upstream mirror."
say ""

idx_tmp="$(mktemp)"
idx_code="$(curl -s -o "$idx_tmp" -w '%{http_code}' --user "$U:$P" \
  "https://$REGISTRY/$ECOSYSTEM/simple/$UPSTREAM_PKG/")"
file_url="$(grep -oE 'href="https://[^"]+"' "$idx_tmp" | head -1 | sed 's/^href="//; s/"$//; s/#.*$//')"
served_path="$(printf '%s' "$file_url" | grep -oE "/($ECOSYSTEM|$ECOSYSTEM-upstream)/" | head -1)"
file_count="$(grep -oE 'href=' "$idx_tmp" | wc -l | tr -d ' ')"
dl_code="n/a"
[ -n "$file_url" ] && dl_code="$(curl -s -o /dev/null -w '%{http_code}' -L --user "$U:$P" "$file_url")"

case "$served_path" in
  *"$ECOSYSTEM-upstream"*) served_label="upstream mirror (fallback)";;
  "/$ECOSYSTEM/")          served_label="Chainguard-built";;
  *)                       served_label="unknown";;
esac

say "Package under test: \`$UPSTREAM_PKG\`"
say ""
say "| Check | Result |"
say "|---|---|"
say "| Index request (\`GET /simple/$UPSTREAM_PKG/\`) | HTTP $idx_code |"
say "| Distributions listed in index | $file_count |"
say "| Served from | $served_label |"
say "| Sample artifact download | HTTP $dl_code |"
say ""
say "Resolved artifact URL:"
say ""
say "\`\`\`"
say "${file_url:-<none>}"
say "\`\`\`"
say ""

if [ "$idx_code" = "200" ] && [ "$dl_code" = "200" ] && [ -n "$served_path" ]; then
  say "**Result: PASS ✅** — \`$UPSTREAM_PKG\` resolved and downloaded via the $served_label."
  PASS=$((PASS+1))
else
  say "**Result: FAIL ❌** — expected HTTP 200 index + artifact; got index=$idx_code artifact=$dl_code."
  FAIL=$((FAIL+1))
fi
say ""
rm -f "$idx_tmp"

# =============================================================== TEST 2 ========
say "---"
say ""
say "## Test 2 — Malware blocklist enforcement"
say ""
say "**Goal:** packages/versions on Chainguard's malware blocklist are provably listed"
say "**and** cannot be pulled from the registry."
say ""

for target in "${MALWARE_TARGETS[@]}"; do
  pkg="${target%%:*}"; ver="${target##*:}"
  say "### \`$pkg\` @ \`$ver\`"
  say ""

  # 1) Confirm the package/version is on the blocklist.
  bl="$(curl -sG -H "Authorization: Bearer $CTOK" \
        --data-urlencode "package_name=$pkg" \
        --data-urlencode "ecosystem=$BLOCKLIST_ECO" \
        "$CONSOLE_API/libraries/v1/malware/blocklist" \
        | jq -c --arg v "$ver" '[.items[] | select(.version==$v)]' 2>/dev/null)"
  listed="$(printf '%s' "$bl" | jq 'length' 2>/dev/null || echo 0)"
  src="$(printf '%s' "$bl" | jq -r '.[0].source // "n/a"' 2>/dev/null)"
  scope="$(printf '%s' "$bl" | jq -r '.[0].scope // "n/a"' 2>/dev/null)"
  reason="$(printf '%s' "$bl" | jq -r '(.[0].reason // []) | .[0:4] | join("; ")' 2>/dev/null)"

  # 2) Attempt to pull it from the registry.
  m_tmp="$(mktemp)"
  m_idx="$(curl -s -o "$m_tmp" -w '%{http_code}' --user "$U:$P" \
           "https://$REGISTRY/$ECOSYSTEM/simple/$pkg/")"
  ver_present=0
  if [ "$m_idx" = "200" ]; then
    ver_present="$(grep -Fc -- "$ver" "$m_tmp" 2>/dev/null)"
    ver_present="${ver_present:-0}"
  fi
  # Direct fetch of the exact malicious artifact (corroborating signal).
  m_dl="$(curl -s -o /dev/null -w '%{http_code}' -L --user "$U:$P" \
          "https://$REGISTRY/$ECOSYSTEM-upstream/simple/$pkg/$ver/$pkg-$ver.tar.gz")"
  rm -f "$m_tmp"

  say "| Check | Result |"
  say "|---|---|"
  say "| On malware blocklist? | $( [ "${listed:-0}" -gt 0 ] && echo "yes (source: $src, scope: $scope)" || echo "not found" ) |"
  say "| Blocklist reason (top) | ${reason:-—} |"
  say "| Registry index (\`GET /simple/$pkg/\`) | HTTP $m_idx |"
  say "| Malicious version \`$ver\` present in index | $( [ "${ver_present:-0}" -gt 0 ] && echo "YES" || echo "no (filtered)" ) |"
  say "| Direct artifact download | HTTP $m_dl |"
  say ""

  # Verdict: the malicious version must be unobtainable.
  if [ "${listed:-0}" -gt 0 ] && { [ "$m_idx" = "404" ] || { [ "${ver_present:-0}" -eq 0 ] && [ "$m_dl" != "200" ]; }; }; then
    if [ "$m_idx" = "404" ]; then
      say "**Result: PASS ✅** — package is fully blocked (registry returns HTTP 404); nothing to install."
    else
      say "**Result: PASS ✅** — package resolves, but malicious version \`$ver\` is filtered from the index and the artifact is unreachable (HTTP $m_dl). pip cannot resolve it."
    fi
    PASS=$((PASS+1))
  elif [ "${listed:-0}" -eq 0 ]; then
    say "**Result: SKIP ⚠️** — \`$pkg@$ver\` is no longer on the blocklist; pick a current target from the endpoint."
  else
    say "**Result: FAIL ❌** — malicious version appears pullable (index=$m_idx, present=$ver_present, download=$m_dl)."
    FAIL=$((FAIL+1))
  fi
  say ""
done

# =============================================================== summary =======
say "---"
say ""
say "## Summary"
say ""
say "**$PASS passed, $FAIL failed.**"
say ""
say "- Upstream fallback lets your developers keep resolving the long tail of packages Chainguard hasn't built yet — no broken builds during migration."
say "- The malware blocklist is enforced at pull time: flagged packages/versions are removed from what the resolver can see, so \`pip install\` of known malware fails closed."
say ""

echo
echo "Report written to: $REPORT"
[ "$FAIL" -eq 0 ]
