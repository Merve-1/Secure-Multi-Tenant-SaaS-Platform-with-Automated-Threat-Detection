#!/usr/bin/env bash
# test-security.sh - attacks the DEPLOYED API and checks it holds.
#   1 tokens   2 cross-tenant on every operation   3 role restrictions
#   4 invalid transitions   5 victim data untouched
# Uses A (admin), B (member), C (reviewer). Passwords are typed at a prompt.
# Optional: EXPIRED_TOKEN=<an ID token older than 1 hour> to test a real expiry.
# Optional: INVALID_TRANSITION_STATUS=409 (what your API returns for a bad transition).
#
#   TEST_EMAIL=a@x.com TEST_EMAIL_B=b@x.com TEST_EMAIL_C=c@x.com ./tests/e2e/test-security.sh
#
# NOTE: this deliberately causes many denials. Expect incident emails from the
# detector, and audit records are kept on purpose.

set -uo pipefail
STACK=sam-fastapi
REGION=eu-north-1
INVALID="${INVALID_TRANSITION_STATUS:-409}"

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
if [ -z "$API_URL" ] || [ "$API_URL" = "None" ]; then echo "Could not read stack outputs."; exit 1; fi

sign_in() {  # sign_in EMAIL ID_TOKEN_VAR ACCESS_TOKEN_VAR
  local pass res id acc
  read -rsp "Password for $1: " pass >&2; echo >&2
  res=$(aws cognito-idp initiate-auth --region "$REGION" --client-id "$CLIENT_ID" \
    --auth-flow USER_PASSWORD_AUTH --auth-parameters USERNAME="$1",PASSWORD="$pass" \
    --output json 2>/dev/null)
  unset pass
  id=$(python3 -c 'import json,sys;print(json.load(sys.stdin)["AuthenticationResult"]["IdToken"])' <<<"$res" 2>/dev/null)
  acc=$(python3 -c 'import json,sys;print(json.load(sys.stdin)["AuthenticationResult"]["AccessToken"])' <<<"$res" 2>/dev/null)
  if [ -z "$id" ]; then echo "Sign-in failed for $1" >&2; exit 1; fi
  printf -v "$2" '%s' "$id"; printf -v "$3" '%s' "$acc"
}
sub_of() {
  python3 - "$1" <<'PY'
import sys, json, base64
p = sys.argv[1].split('.')[1]; p += '=' * (-len(p) % 4)
print(json.loads(base64.urlsafe_b64decode(p))['sub'])
PY
}
forge() {  # forge tamper|expired|none TOKEN [NEW_SUB]
  python3 - "$@" <<'PY'
import sys, json, base64
mode, token = sys.argv[1], sys.argv[2]
h, p, s = token.split('.')
def d(x): return json.loads(base64.urlsafe_b64decode(x + '=' * (-len(x) % 4)))
def e(o): return base64.urlsafe_b64encode(json.dumps(o, separators=(',', ':')).encode()).rstrip(b'=').decode()
claims = d(p)
if mode == 'tamper':
    claims['sub'] = sys.argv[3]; print(f"{h}.{e(claims)}.{s}")
elif mode == 'expired':
    claims['exp'] = 1; print(f"{h}.{e(claims)}.{s}")
else:
    print(f"{e({'alg': 'none', 'typ': 'JWT'})}.{e(claims)}.")
PY
}

sign_in "$TEST_EMAIL"   TOKEN_A ACCESS_A
sign_in "$TEST_EMAIL_B" TOKEN_B ACCESS_B
sign_in "$TEST_EMAIL_C" TOKEN_C ACCESS_C
SUB_A="$(sub_of "$TOKEN_A")"; SUB_B="$(sub_of "$TOKEN_B")"; SUB_C="$(sub_of "$TOKEN_C")"
AUTH_TOKEN=""

PASSED=0; FAILED=0; STATUS=""
BODY_FILE="$(mktemp)"; trap 'rm -f "$BODY_FILE"' EXIT

call() {  # call METHOD PATH [JSON_BODY]   (AUTH_TOKEN empty = no header)
  local tries=0 args
  while :; do
    args=(-s -o "$BODY_FILE" -w '%{http_code}' -X "$1" "$API_URL$2")
    [ -n "$AUTH_TOKEN" ] && args+=(-H "Authorization: Bearer $AUTH_TOKEN")
    [ -n "${3:-}" ] && args+=(-H 'Content-Type: application/json' -d "$3")
    STATUS="$(curl "${args[@]}")"
    if [ "$STATUS" = 429 ] && [ "$tries" -lt 6 ]; then tries=$((tries + 1)); sleep 2; continue; fi
    break
  done
  sleep 0.2
}
raw() {  # raw METHOD PATH HEADER   (sends exactly this header)
  STATUS="$(curl -s -o "$BODY_FILE" -w '%{http_code}' -X "$1" "$API_URL$2" -H "$3")"; sleep 0.2
}
as_a() { AUTH_TOKEN="$TOKEN_A"; }
as_b() { AUTH_TOKEN="$TOKEN_B"; }
as_c() { AUTH_TOKEN="$TOKEN_C"; }
as_none() { AUTH_TOKEN=""; }

pass() { PASSED=$((PASSED + 1)); printf '  PASS  %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL  %s\n        %s\n' "$1" "$(head -c 200 "$BODY_FILE")"; }
check()     { if [ "$STATUS" = "$2" ]; then pass "$1 ($STATUS)"; else fail "$1 (expected $2, got $STATUS)"; fi; }
check_any() { case " $2 " in *" $STATUS "*) pass "$1 ($STATUS)";; *) fail "$1 (expected one of: $2, got $STATUS)";; esac; }
check_value() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected '$3', got '$2')"; fi; }
check_has()    { if grep -q "$2" "$BODY_FILE"; then pass "$1"; else fail "$1 (missing $2)"; fi; }
check_absent() { if grep -q "$2" "$BODY_FILE"; then fail "$1 (found $2)"; else pass "$1"; fi; }
field() { python3 -c "import json;print(json.load(open('$BODY_FILE')).get('$1',''))"; }
t() {  # t USER METHOD PATH EXPECTED DESCRIPTION [BODY]
  "as_$1"; call "$2" "$3" "${6:-}"; check "$5" "$4"
}

echo "API: $API_URL"
echo
echo "Setup"
as_a
call POST /orgs '{"name":"Security Test Org 1"}';                          check "A creates org 1" 201
ORG1="$(field id)"; [ -z "$ORG1" ] && { echo "No org ID; stopping."; exit 1; }
call POST "/orgs/$ORG1/members" "{\"email\":\"$TEST_EMAIL_B\",\"role\":\"member\"}"; check "A adds B (member)" 201
call POST "/orgs/$ORG1/members" "{\"email\":\"$TEST_EMAIL_C\",\"role\":\"reviewer\"}"; check "A adds C (reviewer)" 201
call POST "/orgs/$ORG1/projects" '{"name":"P1"}';                          check "A creates project P1" 201
P1="$(field id)"
call POST "/orgs/$ORG1/projects/$P1/tasks" '{"title":"A task"}';           check "A creates task T1" 201
T1="$(field id)"
as_b
call POST /orgs '{"name":"Victim Org"}';                                   check "B creates org 2 (the victim)" 201
ORG2="$(field id)"; [ -z "$ORG2" ] && { echo "No org 2 ID; stopping."; exit 1; }
call POST "/orgs/$ORG2/projects" '{"name":"Victim project"}';              check "B creates project P2" 201
P2="$(field id)"
call POST "/orgs/$ORG2/projects/$P2/tasks" '{"title":"Victim task"}';      check "B creates task T2" 201
T2="$(field id)"
T1P="/orgs/$ORG1/projects/$P1/tasks"

# ============================================================ 1. TOKENS
echo
echo "1. Missing, forged and wrong tokens"
as_none
call GET /orgs;                                  check "no token: list orgs" 401
call POST /orgs '{"name":"x"}';                  check "no token: create org" 401
call GET "/orgs/$ORG1";                          check "no token: read org" 401
call DELETE "/orgs/$ORG1";                       check "no token: delete org" 401
call GET "/orgs/$ORG1/audit";                    check "no token: read audit trail" 401
call GET /no/such/route;                         check "no token: unknown route" 401
raw GET /orgs "Authorization: Bearer garbage";   check "garbage token" 401
raw GET /orgs "Authorization: garbage";          check "no Bearer scheme" 401
raw GET /orgs "Authorization: Bearer ";          check "empty bearer" 401
raw GET /orgs "Authorization: Basic dXNlcjpwYXNz"; check "Basic auth" 401
raw GET "/orgs/$ORG1" "Authorization: Bearer $(forge tamper "$TOKEN_B" "$SUB_A")"
check "token with a swapped sub (impersonating admin A)" 401
raw GET /orgs "Authorization: Bearer $(forge none "$TOKEN_A")";  check "alg=none token" 401
raw GET /orgs "Authorization: Bearer $(forge expired "$TOKEN_A")"
check "token with exp in the past (signature no longer valid)" 401
if [ -n "${EXPIRED_TOKEN:-}" ]; then
  raw GET /orgs "Authorization: Bearer $EXPIRED_TOKEN";  check "REAL expired token" 401
else
  echo "  SKIP  real expired token (set EXPIRED_TOKEN to an ID token older than 1 hour)"
fi
raw GET /orgs "Authorization: Bearer $ACCESS_A"
check_any "access token instead of ID token (no email claim)" "401 403"
call GET /health;                                check "health is public" 200

# ============================================================ 2. CROSS-TENANT
echo
echo "2. Cross-tenant: every operation on the victim org, as two outsiders"
OPS=(
 "GET|/orgs/$ORG2|"
 "PATCH|/orgs/$ORG2|{\"name\":\"pwned\"}"
 "DELETE|/orgs/$ORG2|"
 "GET|/orgs/$ORG2/members|"
 "POST|/orgs/$ORG2/members|{\"email\":\"@EMAIL@\",\"role\":\"admin\"}"
 "PATCH|/orgs/$ORG2/members/$SUB_B|{\"role\":\"reviewer\"}"
 "PATCH|/orgs/$ORG2/members/@SUB@|{\"role\":\"admin\"}"
 "DELETE|/orgs/$ORG2/members/$SUB_B|"
 "DELETE|/orgs/$ORG2/members/@SUB@|"
 "GET|/orgs/$ORG2/projects|"
 "POST|/orgs/$ORG2/projects|{\"name\":\"x\"}"
 "GET|/orgs/$ORG2/projects/$P2|"
 "PATCH|/orgs/$ORG2/projects/$P2|{\"name\":\"pwned\"}"
 "DELETE|/orgs/$ORG2/projects/$P2|"
 "GET|/orgs/$ORG2/projects/$P2/tasks|"
 "POST|/orgs/$ORG2/projects/$P2/tasks|{\"title\":\"x\"}"
 "GET|/orgs/$ORG2/projects/$P2/tasks/$T2|"
 "PATCH|/orgs/$ORG2/projects/$P2/tasks/$T2|{\"title\":\"pwned\"}"
 "DELETE|/orgs/$ORG2/projects/$P2/tasks/$T2|"
 "GET|/orgs/$ORG2/approvals|"
 "POST|/orgs/$ORG2/projects/$P2/tasks/$T2/submit|"
 "POST|/orgs/$ORG2/projects/$P2/tasks/$T2/withdraw|"
 "POST|/orgs/$ORG2/projects/$P2/tasks/$T2/approve|"
 "POST|/orgs/$ORG2/projects/$P2/tasks/$T2/request-changes|{\"comment\":\"x\"}"
 "POST|/orgs/$ORG2/projects/$P2/tasks/$T2/reopen|"
 "GET|/orgs/$ORG2/audit|"
)
for who in a c; do
  "as_$who"
  if [ "$who" = a ]; then email="$TEST_EMAIL"; sub="$SUB_A"; else email="$TEST_EMAIL_C"; sub="$SUB_C"; fi
  bad=0
  for op in "${OPS[@]}"; do
    IFS='|' read -r m p b <<<"$op"
    p="${p//@SUB@/$sub}"; b="${b//@EMAIL@/$email}"; b="${b//@SUB@/$sub}"
    call "$m" "$p" "$b"
    if [ "$STATUS" != 404 ]; then
      bad=1; FAILED=$((FAILED + 1)); echo "  FAIL  $who: $m $p (expected 404, got $STATUS)"
    fi
  done
  [ "$bad" = 0 ] && { PASSED=$((PASSED + 1)); echo "  PASS  user ${who^^}: all ${#OPS[@]} operations on the victim org return 404"; }
done

echo
echo "Existence is not revealed, and IDs cannot be mixed across tenants"
as_a
call GET "/orgs/org-doesnotexist0000";  S1="$STATUS"; B1="$(cat "$BODY_FILE")"
call GET "/orgs/$ORG2";                 S2="$STATUS"; B2="$(cat "$BODY_FILE")"
check_value "a real foreign org and a missing org answer identically" "$S1 $B1" "$S2 $B2"
call GET /orgs; check "A lists own orgs" 200
check_absent "victim org is not in A's list" "$ORG2"
as_c; call GET /orgs; check_absent "victim org is not in C's list" "$ORG2"
as_b
t b GET   "/orgs/$ORG2/projects/$P1"            404 "org 1 project ID under org 2 path"
t b GET   "/orgs/$ORG2/projects/$P1/tasks"      404 "org 1 project's task list under org 2 path"
t b GET   "/orgs/$ORG2/projects/$P1/tasks/$T1"  404 "org 1 task under org 2 path"
t b PATCH "/orgs/$ORG2/projects/$P1/tasks/$T1"  404 "edit org 1 task via org 2 path" '{"title":"x"}'
t b DELETE "/orgs/$ORG2/projects/$P1/tasks/$T1" 404 "delete org 1 task via org 2 path"
t b POST  "/orgs/$ORG2/projects/$P1/tasks"      404 "create a task in org 1's project via org 2 path" '{"title":"x"}'
t b POST  "/orgs/$ORG2/projects/$P1/tasks/$T1/submit" 404 "submit org 1 task via org 2 path"
t a GET   "/orgs/$ORG1/projects/$P2"            404 "org 2 project ID under org 1 path"
t a GET   "/orgs/$ORG1/projects/$P2/tasks/$T2"  404 "org 2 task under org 1 path"
as_a
for bad_id in "bad%20id" "$(python3 -c 'print("a"*65)')"; do
  call GET "/orgs/$bad_id"; check_any "malformed org ID is rejected" "400 404 422"
done

# ============================================================ 3. ROLES
echo
echo "3. Role restrictions inside one organization"
echo " Reviewer C: reads only"
t c GET  "/orgs/$ORG1"                  200 "reviewer reads org"
t c GET  "/orgs/$ORG1/projects"         200 "reviewer lists projects"
t c GET  "$T1P/$T1"                     200 "reviewer reads a task"
t c GET  "/orgs/$ORG1/approvals"        200 "reviewer lists approvals"
t c POST "/orgs/$ORG1/projects"         403 "reviewer cannot create a project" '{"name":"x"}'
t c PATCH "/orgs/$ORG1/projects/$P1"    403 "reviewer cannot edit a project" '{"name":"x"}'
t c DELETE "/orgs/$ORG1/projects/$P1"   403 "reviewer cannot delete a project"
t c POST "$T1P"                         403 "reviewer cannot create a task" '{"title":"x"}'
t c PATCH "$T1P/$T1"                    403 "reviewer cannot edit a task" '{"title":"x"}'
t c DELETE "$T1P/$T1"                   403 "reviewer cannot delete a task"
t c POST "$T1P/$T1/submit"              403 "reviewer cannot submit a task"
t c PATCH "/orgs/$ORG1"                 403 "reviewer cannot rename the org" '{"name":"x"}'
t c DELETE "/orgs/$ORG1"                403 "reviewer cannot delete the org"
t c POST "/orgs/$ORG1/members"          403 "reviewer cannot add members" "{\"email\":\"$TEST_EMAIL_C\",\"role\":\"admin\"}"
t c PATCH "/orgs/$ORG1/members/$SUB_C"  403 "reviewer cannot promote self" '{"role":"admin"}'
t c DELETE "/orgs/$ORG1/members/$SUB_B" 403 "reviewer cannot remove others"
t c GET  "/orgs/$ORG1/audit"            403 "reviewer cannot read the audit trail"

echo " Member B: own work only"
call_b_task() { as_b; call POST "$T1P" '{"title":"B task"}'; }
call_b_task;                                                   check "member creates a task" 201
TB="$(field id)"
t b POST "/orgs/$ORG1/projects"         201 "member creates a project" '{"name":"B project"}'
PB="$(field id)"
t b PATCH "$T1P/$TB"                    200 "member edits own task" '{"status":"in_progress"}'
t b PATCH "$T1P/$T1"                    403 "member cannot edit someone else's task" '{"title":"x"}'
t b DELETE "$T1P/$T1"                   403 "member cannot delete someone else's task"
t b DELETE "/orgs/$ORG1/projects/$P1"   403 "member cannot delete a project"
t b PATCH "/orgs/$ORG1"                 403 "member cannot rename the org" '{"name":"x"}'
t b DELETE "/orgs/$ORG1"                403 "member cannot delete the org"
t b POST "/orgs/$ORG1/members"          403 "member cannot add members" "{\"email\":\"$TEST_EMAIL_B\",\"role\":\"admin\"}"
t b PATCH "/orgs/$ORG1/members/$SUB_B"  403 "member cannot promote self" '{"role":"admin"}'
t b PATCH "/orgs/$ORG1/members/$SUB_C"  403 "member cannot change another role" '{"role":"admin"}'
t b DELETE "/orgs/$ORG1/members/$SUB_C" 403 "member cannot remove others"
t b GET  "/orgs/$ORG1/audit"            403 "member cannot read the audit trail"

echo " Fields a client must not be able to set"
t b POST "/orgs/$ORG1/projects"         422 "tenant ID in a body is rejected" "{\"name\":\"x\",\"org_id\":\"$ORG2\"}"
t b POST /orgs                          422 "role in the create-org body is rejected" '{"name":"x","role":"admin"}'
t b PATCH "$T1P/$TB"                    422 "cannot set approval_state through PATCH" '{"approval_state":"approved"}'
t b PATCH "$T1P/$TB"                    422 "cannot set created_by through PATCH" "{\"created_by\":\"$SUB_A\"}"
t b POST "$T1P"                         422 "cannot create a task as approved" '{"title":"x","approval_state":"approved"}'
t b POST "$T1P"                         422 "invalid task status is rejected" '{"title":"x","status":"approved"}'
t b PATCH "$T1P/$TB"                    422 "empty update is rejected" '{}'

# ============================================================ 4. TRANSITIONS
echo
echo "4. Invalid transitions and the workflow rules"
call_new_task() {  # call_new_task USER TITLE -> sets NEW
  "as_$1"; call POST "$T1P" "{\"title\":\"$2\"}"; NEW="$(field id)"
}
W="$TB"
echo " Draft task"
t c POST "$T1P/$W/approve"          "$INVALID" "approve a draft"
t b POST "$T1P/$W/withdraw"         403 "member cannot withdraw a draft (never submitted by them)"
t a POST "$T1P/$W/withdraw"         "$INVALID" "admin withdrawing a draft is an invalid transition"
t c POST "$T1P/$W/request-changes"  "$INVALID" "request changes on a draft" '{"comment":"x"}'
t a POST "$T1P/$W/reopen"           "$INVALID" "reopen a draft"
t c POST "$T1P/$(python3 -c 'import uuid;print(uuid.uuid4())')/approve" 404 "approve a task that does not exist"
echo " Submitted task is locked"
t b POST "$T1P/$W/submit"           200 "member submits own task"
t b POST "$T1P/$W/submit"           "$INVALID" "submit twice"
t b POST "$T1P/$W/approve"          403 "member cannot approve (not a reviewer)"
t b PATCH "$T1P/$W"                 409 "edit a submitted task (locked)" '{"title":"changed"}'
t b DELETE "$T1P/$W"                409 "delete a submitted task (locked)"
t a DELETE "$T1P/$W"                409 "even an admin cannot delete a submitted task"
echo " Approved task"
t c POST "$T1P/$W/approve"          200 "reviewer approves"
t c POST "$T1P/$W/approve"          "$INVALID" "approve twice"
t b POST "$T1P/$W/submit"           "$INVALID" "submit an approved task"
t b POST "$T1P/$W/withdraw"         "$INVALID" "withdraw an approved task"
t b PATCH "$T1P/$W"                 409 "edit an approved task (locked)" '{"title":"changed"}'
t b POST "$T1P/$W/reopen"           403 "member cannot reopen"
t c POST "$T1P/$W/reopen"           403 "reviewer cannot reopen"
t a POST "$T1P/$W/reopen"           200 "admin reopens"
t b PATCH "$T1P/$W"                 200 "task is editable again after reopen" '{"title":"reopened"}'
echo " Changes requested and withdraw"
call_new_task b "W2"; W2="$NEW"
t b POST "$T1P/$W2/submit"          200 "submit W2"
t c POST "$T1P/$W2/request-changes" 200 "reviewer requests changes" '{"comment":"please fix"}'
as_b; call GET "$T1P/$W2"; check_value "state is changes_requested" "$(field approval_state)" changes_requested
t b PATCH "$T1P/$W2"                200 "author can edit after changes requested" '{"description":"fixed"}'
t b POST "$T1P/$W2/submit"          200 "resubmit W2"
t b POST "$T1P/$W2/withdraw"        200 "author withdraws"
echo " Nobody reviews their own submission"
call_new_task a "W3"; W3="$NEW"
t a POST "$T1P/$W3/submit"          200 "admin submits W3"
t a POST "$T1P/$W3/approve"         403 "admin cannot approve own submission"
t a POST "$T1P/$W3/request-changes" 403 "admin cannot request changes on own submission" '{"comment":"x"}'
t a POST "$T1P/$W3/withdraw"        200 "admin withdraws W3"

# ============================================================ 5. VICTIM INTACT
echo
echo "5. The victim's data was not touched"
as_b
call GET "/orgs/$ORG2";                           check "B reads org 2" 200
check_value "org name unchanged" "$(field name)" "Victim Org"
check_value "member count unchanged" "$(field member_count)" 1
call GET "/orgs/$ORG2/projects/$P2";              check "project still exists" 200
check_value "project name unchanged" "$(field name)" "Victim project"
call GET "/orgs/$ORG2/projects/$P2/tasks/$T2";    check "task still exists" 200
check_value "task title unchanged" "$(field title)" "Victim task"
call GET "/orgs/$ORG2/members";                   check "member list" 200
check_absent "no outsider was added" "$SUB_A"
check_absent "no outsider was added (C)" "$SUB_C"
call GET "/orgs/$ORG2/audit";                     check "B reads org 2's audit trail" 200
check_absent "outsider probes are not in the victim's trail (A)" "$SUB_A"
check_absent "outsider probes are not in the victim's trail (C)" "$SUB_C"
if [ -n "$AUDIT_TABLE" ] && [ "$AUDIT_TABLE" != "None" ]; then
  aws dynamodb query --region "$REGION" --table-name "$AUDIT_TABLE" \
    --key-condition-expression "PK = :p" \
    --expression-attribute-values "{\":p\":{\"S\":\"USER#$SUB_C\"}}" > "$BODY_FILE" 2>&1
  check_has "the probes were recorded under the attacker" "not_a_member"
fi

# ============================================================ cleanup
echo
echo "Last-admin protection, then cleanup (audit records are kept on purpose)"
t a DELETE "/orgs/$ORG1/members/$SUB_A" 409 "the last admin cannot leave"
t a PATCH  "/orgs/$ORG1/members/$SUB_A" 409 "the last admin cannot be demoted" '{"role":"member"}'
for task in "$T1" "$W" "$W2" "$W3"; do
  t a DELETE "$T1P/$task" 204 "A deletes task $task"
done
t a DELETE "/orgs/$ORG1/projects/$P1" 204 "A deletes P1"
t a DELETE "/orgs/$ORG1/projects/$PB" 204 "A deletes B's project"
t a DELETE "/orgs/$ORG1/members/$SUB_B" 204 "A removes B"
t a DELETE "/orgs/$ORG1/members/$SUB_C" 204 "A removes C"
t a DELETE "/orgs/$ORG1" 204 "A deletes org 1"
t b DELETE "/orgs/$ORG2/projects/$P2/tasks/$T2" 204 "B deletes T2"
t b DELETE "/orgs/$ORG2/projects/$P2" 204 "B deletes P2"
t b DELETE "/orgs/$ORG2" 204 "B deletes org 2"

echo
echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]