#!/usr/bin/env bash
# test-incidents.sh - triggers the detector on the DEPLOYED stack.
# A = admin, C = reviewer. C makes forbidden calls until the detector raises an
# incident, then once more to prove deduplication. Needs no extra permissions
# beyond Query on the incident table. Passwords are typed at a prompt.
#
#   TEST_EMAIL=a@x.com TEST_EMAIL_C=c@x.com ./tests/e2e/test-incidents.sh

set -uo pipefail
STACK=sam-fastapi; REGION=eu-north-1
: "${TEST_EMAIL:?Set TEST_EMAIL (user A, admin)}"
: "${TEST_EMAIL_C:?Set TEST_EMAIL_C (user C, reviewer)}"

out() { aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
  --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
API_URL="$(out ApiUrl)"; API_URL="${API_URL%/}"
CLIENT_ID="$(out UserPoolClientId)"
INC_TABLE="$(out IncidentTableName)"
if [ -z "$INC_TABLE" ] || [ "$INC_TABLE" = "None" ]; then echo "IncidentTableName not found. Deploy first."; exit 1; fi

sign_in() {
  local pass token
  read -rsp "Password for $1: " pass >&2; echo >&2
  token=$(aws cognito-idp initiate-auth --region "$REGION" --client-id "$CLIENT_ID" \
    --auth-flow USER_PASSWORD_AUTH --auth-parameters USERNAME="$1",PASSWORD="$pass" \
    --query AuthenticationResult.IdToken --output text 2>/dev/null)
  unset pass
  if [ -z "$token" ] || [ "$token" = "None" ]; then echo "Sign-in failed for $1" >&2; return 1; fi
  echo "$token"
}
sub_of() { python3 - "$1" <<'PY'
import sys, json, base64
p = sys.argv[1].split('.')[1]; p += '=' * (-len(p) % 4)
print(json.loads(base64.urlsafe_b64decode(p))['sub'])
PY
}

TOKEN_A="$(sign_in "$TEST_EMAIL")" || exit 1
TOKEN_C="$(sign_in "$TEST_EMAIL_C")" || exit 1
SUB_C="$(sub_of "$TOKEN_C")"

PASSED=0; FAILED=0; BODY="$(mktemp)"; trap 'rm -f "$BODY"' EXIT
pass() { PASSED=$((PASSED + 1)); echo "  PASS  $1"; }
fail() { FAILED=$((FAILED + 1)); echo "  FAIL  $1"; }
call() { curl -s -o "$BODY" -w '%{http_code}' -X "$1" "$API_URL$2" \
  -H "Authorization: Bearer $3" -H 'Content-Type: application/json' ${4:+-d "$4"}; }
field() { python3 -c "import json;print(json.load(open('$BODY')).get('$1',''))"; }

count_incidents() {  # incidents for C's user ID in this test's org
  aws dynamodb query --region "$REGION" --table-name "$INC_TABLE" \
    --key-condition-expression "PK = :p" \
    --expression-attribute-values '{":p":{"S":"INCIDENT"}}' --no-scan-index-forward \
    --max-items 200 > "$BODY" 2>&1
  python3 - "$BODY" "$SUB_C" "$ORG" <<'PY'
import json, sys
body, actor, org = sys.argv[1:4]
try:
    items = json.load(open(body)).get("Items", [])
except Exception:
    print(-1); raise SystemExit
print(sum(1 for i in items if i["actor_id"]["S"] == actor and i.get("org_id", {}).get("S") == org))
PY
}

echo "Setup"
c="$(call POST /orgs "$TOKEN_A" '{"name":"Incident Test Org"}')"
[ "$c" = 201 ] && pass "A creates organization" || { fail "A creates organization ($c)"; exit 1; }
ORG="$(field id)"
c="$(call POST "/orgs/$ORG/members" "$TOKEN_A" "{\"email\":\"$TEST_EMAIL_C\",\"role\":\"reviewer\"}")"
[ "$c" = 201 ] && pass "A adds C as reviewer" || fail "A adds C as reviewer ($c)"

echo; echo "Reviewer makes 6 forbidden calls (threshold is 5 in 5 minutes)"
for i in 1 2 3 4 5 6; do
  c="$(call POST "/orgs/$ORG/projects" "$TOKEN_C" '{"name":"nope"}')"
  [ "$c" = 403 ] || fail "call $i expected 403, got $c"
  sleep 1
done
pass "6 denials sent"

echo; echo "Waiting for the detector (up to 90 seconds)"
n=0
for i in $(seq 1 18); do n="$(count_incidents)"; [ "$n" -ge 1 ] && break; sleep 5; done
[ "$n" = 1 ] && pass "exactly one incident was created" || fail "expected 1 incident, found $n"

echo; echo "One more denial must NOT create a second incident (deduplication)"
call POST "/orgs/$ORG/projects" "$TOKEN_C" '{"name":"nope"}' >/dev/null
sleep 30
n="$(count_incidents)"
[ "$n" = 1 ] && pass "still one incident" || fail "expected 1 incident, found $n (a 5-minute window boundary can cause this; rerun once)"

echo; echo "Cleanup (audit records and incidents are kept on purpose)"
call DELETE "/orgs/$ORG/members/$SUB_C" "$TOKEN_A" >/dev/null
c="$(call DELETE "/orgs/$ORG" "$TOKEN_A")"
[ "$c" = 204 ] && pass "A deletes the organization" || fail "A deletes the organization ($c)"

echo; echo "Check your inbox for the incident email."
echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]