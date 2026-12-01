#!/usr/bin/env bash
# test-waf.sh - proves the WAF blocks on the DEPLOYED stack.
# 1) normal request passes, 2) core rules block an XSS probe, 3) the rate rule blocks a flood.
# Needs no login. Run it LAST in a session: after the flood, your IP is blocked for a few minutes.

set -uo pipefail
STACK=sam-fastapi
REGION=eu-north-1
RATE_LIMIT="${RATE_LIMIT:-300}"

URL="$(aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
  --query "Stacks[0].Outputs[?OutputKey=='ApiProtectedUrl'].OutputValue" --output text)"
URL="${URL%/}"
if [ -z "$URL" ] || [ "$URL" = "None" ]; then echo "ApiProtectedUrl not found. Deploy first."; exit 1; fi

PASSED=0; FAILED=0
ok()   { PASSED=$((PASSED + 1)); echo "  PASS  $1"; }
bad()  { FAILED=$((FAILED + 1)); echo "  FAIL  $1"; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

echo "Through CloudFront: $URL"
echo
echo "1. Normal traffic passes the WAF"
# No token, so API Gateway itself answers 401. That proves the request got past the WAF.
c="$(code "$URL/orgs")"
[ "$c" = "401" ] && ok "plain request reaches the API (401 from the authorizer)" || bad "expected 401, got $c"

echo
echo "2. Core managed rules block an attack pattern"
c="$(code "$URL/orgs?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")"
[ "$c" = "403" ] && ok "XSS in the query string is blocked (403)" || bad "expected 403, got $c"

echo
echo "3. Rate rule blocks a flood from one IP (limit $RATE_LIMIT per 5 minutes)"
COUNT=$((RATE_LIMIT + 150))
echo "  sending $COUNT requests..."
seq "$COUNT" | xargs -P 20 -I{} curl -s -o /dev/null "$URL/orgs"
blocked=no
for i in 1 2 3 4 5 6 7 8; do
  c="$(code "$URL/orgs")"
  echo "  check $i: $c"
  if [ "$c" = "403" ]; then blocked=yes; break; fi
  sleep 20
done
[ "$blocked" = yes ] && ok "flood is blocked (403)" || bad "never blocked (rate rules can take a minute or two to act; rerun, or check the WAF metrics)"

echo
echo "NOTE: the direct execute-api URL is NOT behind this WAF (see the bypass gap)."
echo "Your IP stays blocked until your request rate drops, usually a few minutes."
echo
echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]