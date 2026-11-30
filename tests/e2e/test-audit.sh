#!/usr/bin/env bash
# test-audit.sh - checks the application audit trail on the DEPLOYED API:
# success records, denied attempts, who may read the trail, filters, isolation
# between organizations, and that audit history outlives the organization.
#
# Uses three existing Cognito users:
#   A = organization admin, B = member, C = reviewer
#
#   TEST_EMAIL=a@x.com TEST_EMAIL_B=b@x.com TEST_EMAIL_C=c@x.com ./tests/e2e/test-audit.sh
#
# Passwords are typed at a prompt and are never stored or printed.
# The script removes the data it creates. Audit records are deliberately kept.

set -uo pipefail
STACK=sam-fastapi
REGION=eu-north-1

: "${TEST_EMAIL:?Set TEST_EMAIL (user A, admin)}"
: "${TEST_EMAIL_B:?Set TEST_EMAIL_B (user B, member)}"
: "${TEST_EMAIL_C:?Set TEST_EMAIL_C (user C, reviewer)}"

out() {
  aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
API_URL="$(out ApiUrl)"; API_URL="${API_URL%/}"
CLIENT_ID="$(out UserPoolClientId)"
AUDIT_TABLE="$(out AuditTableName)"
if [ -z "$API_URL" ] || [ "$API_URL" = "None" ] || [ -z "$AUDIT_TABLE" ] || [ "$AUDIT_TABLE" = "None" ]; then
  echo "Could not read stack outputs (ApiUrl, AuditTableName). Deploy the audit table first."; exit 1
fi

sign_in() {
  local pass token
  read -rsp "Password for $1: " pass >&2; echo >&2
  token=$(aws cognito-idp initiate-auth --region "$REGION" --client-id "$CLIENT_ID" \
    --auth-flow USER_PASSWORD_AUTH \
    --auth-parameters USERNAME="$1",PASSWORD="$pass" \
    --query AuthenticationResult.IdToken --output text 2>/dev/null)
  unset pass
  if [ -z "$token" ] || [ "$token" = "None" ]; then echo "Sign-in failed for $1" >&2; return 1; fi
  echo "$token"
}

sub_of() {
  python3 - "$1" <<'PY'
import sys, json, base64
p = sys.argv[1].split('.')[1]
p += '=' * (-len(p) % 4)
print(json.loads(base64.urlsafe_b64decode(p))['sub'])
PY
}

TOKEN_A="$(sign_in "$TEST_EMAIL")" || exit 1
TOKEN_B="$(sign_in "$TEST_EMAIL_B")" || exit 1
TOKEN_C="$(sign_in "$TEST_EMAIL_C")" || exit 1
SUB_A="$(sub_of "$TOKEN_A")"; SUB_B="$(sub_of "$TOKEN_B")"; SUB_C="$(sub_of "$TOKEN_C")"
AUTH_TOKEN="$TOKEN_A"

PASSED=0; FAILED=0; STATUS=""
BODY_FILE="$(mktemp)"; trap 'rm -f "$BODY_FILE"' EXIT

call() {  # call METHOD PATH [JSON_BODY]
  local args=(-s -o "$BODY_FILE" -w '%{http_code}' -X "$1" "$API_URL$2"
              -H "Authorization: Bearer $AUTH_TOKEN")
  [ -n "${3:-}" ] && args+=(-H 'Content-Type: application/json' -d "$3")
  STATUS="$(curl "${args[@]}")"
}
as_a() { AUTH_TOKEN="$TOKEN_A"; }
as_b() { AUTH_TOKEN="$TOKEN_B"; }
as_c() { AUTH_TOKEN="$TOKEN_C"; }

pass() { PASSED=$((PASSED + 1)); printf '  PASS  %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL  %s\n        %s\n' "$1" "$(head -c 300 "$BODY_FILE")"; }
check() { if [ "$STATUS" = "$2" ]; then pass "$1 ($STATUS)"; else fail "$1 (expected $2, got $STATUS)"; fi; }
field() { python3 -c "import json;print(json.load(open('$BODY_FILE')).get('$1',''))"; }
check_has() { if grep -q "$2" "$BODY_FILE"; then pass "$1"; else fail "$1 (missing $2)"; fi; }
check_absent() { if grep -q "$2" "$BODY_FILE"; then fail "$1 (found $2)"; else pass "$1"; fi; }

# Look inside the audit list in the last response.
event_field() {  # event_field ACTION OUTCOME FIELD -> value from the first match
  python3 - "$BODY_FILE" "$1" "$2" "$3" <<'PY'
import json, sys
body, action, outcome, name = sys.argv[1:5]
for item in json.load(open(body)).get("items", []):
    if item["action"] == action and item["outcome"] == outcome:
        print(item.get(name) or ""); break
PY
}
check_event() {  # check_event DESCRIPTION ACTION OUTCOME ACTOR_ID
  local found
  found="$(python3 - "$BODY_FILE" "$2" "$3" "$4" <<'PY'
import json, sys
body, action, outcome, actor = sys.argv[1:5]
items = json.load(open(body)).get("items", [])
print("yes" if any(i["action"] == action and i["outcome"] == outcome and i["actor_id"] == actor
                   for i in items) else "no")
PY
)"
  if [ "$found" = "yes" ]; then pass "$1"; else fail "$1 (no $3 '$2' record by that actor)"; fi
}
check_value() {  # check_value DESCRIPTION ACTUAL EXPECTED
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected '$3', got '$2')"; fi
}
check_set() {  # check_set DESCRIPTION VALUE  (must be non-empty)
  if [ -n "$2" ] && [ "$2" != "None" ]; then pass "$1"; else fail "$1 (empty)"; fi
}
urlencode() { python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))" "$1"; }

echo "API: $API_URL"
echo
echo "Setup"
as_a
call POST /orgs '{"name":"Audit Test Org"}';                          check "A creates organization" 201
ORG="$(field id)"
if [ -z "$ORG" ]; then echo "No organization ID returned; stopping."; exit 1; fi
call POST "/orgs/$ORG/members" "{\"email\":\"$TEST_EMAIL_B\",\"role\":\"member\"}"
check "A adds B as member" 201
call POST "/orgs/$ORG/members" "{\"email\":\"$TEST_EMAIL_C\",\"role\":\"reviewer\"}"
check "A adds C as reviewer" 201
call POST "/orgs/$ORG/projects" '{"name":"Audited project"}';         check "A creates a project" 201
PID="$(field id)"
AUDIT="/orgs/$ORG/audit"

echo
echo "Success records"
call GET "$AUDIT";                                                    check "admin reads the audit trail" 200
check_event "organization creation is recorded" org.create success "$SUB_A"
check_event "adding a member is recorded" member.add success "$SUB_A"
check_event "project creation is recorded" project.create success "$SUB_A"
check_value "record names the target type" "$(event_field project.create success target_type)" project
check_value "record names the target" "$(event_field project.create success target_id)" "$PID"
for f in id timestamp actor_id action outcome request_id method path; do
  check_set "record has $f" "$(event_field org.create success "$f")"
done
check_has "records carry the HTTP method" '"method":"POST"'
check_absent "records hold no emails" "@"

echo
echo "Denied attempts by members of the organization"
as_c
call POST "/orgs/$ORG/projects" '{"name":"reviewer attempt"}';        check "reviewer cannot create a project" 403
as_b
call POST "/orgs/$ORG/members" "{\"email\":\"$TEST_EMAIL_C\",\"role\":\"admin\"}"
check "member cannot add members" 403
call DELETE "/orgs/$ORG/projects/$PID";                               check "member cannot delete a project" 403
call GET "$AUDIT";                                                    check "member cannot read the audit trail" 403
as_c
call GET "$AUDIT";                                                    check "reviewer cannot read the audit trail" 403
as_a
call GET "$AUDIT?outcome=denied";                                     check "admin lists denied attempts" 200
check_event "reviewer's project.write attempt" project.write denied "$SUB_C"
check_event "member's member.manage attempt" member.manage denied "$SUB_B"
check_event "member's project.delete attempt" project.delete denied "$SUB_B"
check_event "member's audit.read attempt" audit.read denied "$SUB_B"
check_event "reviewer's audit.read attempt" audit.read denied "$SUB_C"
check_value "denial records the reason" "$(event_field project.write denied reason)" insufficient_role
check_value "denial records the target" "$(event_field project.delete denied target_id)" "$PID"
check_absent "denied filter returns no successes" '"outcome":"success"'

echo
echo "Filters, pagination and validation"
call GET "$AUDIT?actor_id=$SUB_C";                                    check "filter by actor" 200
check_absent "only that actor's records" "$SUB_B"
call GET "$AUDIT?action=project.create";                              check "filter by action" 200
check_has "action filter finds it" "project.create"
check_absent "action filter excludes others" "member.add"
call GET "$AUDIT?since=2999-01-01T00:00:00Z";                         check "filter by time (future)" 200
check_value "no records in the future" "$(field items)" "[]"
call GET "$AUDIT?limit=1";                                            check "page of one record" 200
CURSOR="$(field next_cursor)"
check_set "a next cursor is returned" "$CURSOR"
call GET "$AUDIT?limit=1&cursor=$(urlencode "$CURSOR")";              check "follow the cursor" 200
call GET "$AUDIT?limit=0";                                            check "limit 0 rejected" 422
call GET "$AUDIT?outcome=maybe";                                      check "bad outcome rejected" 422
call GET "$AUDIT?since=notadate";                                     check "bad date rejected" 422
call GET "$AUDIT?cursor=nope";                                        check "bad cursor rejected" 422

echo
echo "Audit records cannot be changed through the API"
call POST "$AUDIT" '{}';                                              check "POST is not allowed" 405
call PATCH "$AUDIT" '{}';                                             check "PATCH is not allowed" 405
call DELETE "$AUDIT";                                                 check "DELETE is not allowed" 405

echo
echo "Outsiders cannot reach or pollute another organization's trail"
as_b
call POST /orgs '{"name":"B Org"}';                                   check "B creates own organization" 201
ORG2="$(field id)"
as_c
call GET "/orgs/$ORG2/projects";                                      check "C (not a member) gets 404" 404
as_b
call GET "/orgs/$ORG2/audit";                                         check "B reads own audit trail" 200
check_absent "outsider's probe is not in the probed org's trail" "$SUB_C"
check_absent "no not_a_member record in the probed org" "not_a_member"
as_a
call GET "/orgs/$ORG2/audit";                                         check "A cannot read B's audit trail" 404
aws dynamodb query --region "$REGION" --table-name "$AUDIT_TABLE" \
  --key-condition-expression "PK = :p" \
  --expression-attribute-values "{\":p\":{\"S\":\"USER#$SUB_C\"}}" > "$BODY_FILE" 2>&1
check_has "probe is recorded under the caller" "not_a_member"
check_has "probe record names the probed org" "$ORG2"
check_has "probe record is set to expire" "expires_at"

echo
echo "Cleanup (audit records are kept on purpose)"
as_b
call DELETE "/orgs/$ORG2";                                            check "B deletes own organization" 204
as_a
call DELETE "/orgs/$ORG/projects/$PID";                               check "A deletes the project" 204
call DELETE "/orgs/$ORG/members/$SUB_B";                              check "A removes B" 204
call DELETE "/orgs/$ORG/members/$SUB_C";                              check "A removes C" 204
call DELETE "/orgs/$ORG";                                             check "A deletes the organization" 204
call GET "$AUDIT";                                                    check "organization is gone from the API" 404
aws dynamodb query --region "$REGION" --table-name "$AUDIT_TABLE" \
  --key-condition-expression "PK = :p" \
  --expression-attribute-values "{\":p\":{\"S\":\"TENANT#$ORG\"}}" > "$BODY_FILE" 2>&1
check_has "audit history survives deleting the organization" "org.delete"

echo
echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]