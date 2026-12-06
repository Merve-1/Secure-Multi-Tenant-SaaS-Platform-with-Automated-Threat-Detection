#!/usr/bin/env bash
# test-validation.sh - input validation on the DEPLOYED API, then WAF vs direct.
# Uses user A only. Password is typed at a prompt.
#   TEST_EMAIL=a@x.com ./tests/e2e/test-validation.sh
# Run it BEFORE test-waf.sh: that script floods and blocks your IP for a while.

set -uo pipefail
STACK=sam-fastapi; REGION=eu-north-1
: "${TEST_EMAIL:?Set TEST_EMAIL (user A, admin)}"

out() { aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
  --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
API_URL="$(out ApiUrl)"; API_URL="${API_URL%/}"
PROTECTED="$(out ApiProtectedUrl)"; PROTECTED="${PROTECTED%/}"
CLIENT_ID="$(out UserPoolClientId)"
[ -z "$API_URL" ] || [ "$API_URL" = "None" ] && { echo "Could not read stack outputs."; exit 1; }

read -rsp "Password for $TEST_EMAIL: " PASS; echo
TOKEN=$(aws cognito-idp initiate-auth --region "$REGION" --client-id "$CLIENT_ID" \
  --auth-flow USER_PASSWORD_AUTH --auth-parameters USERNAME="$TEST_EMAIL",PASSWORD="$PASS" \
  --query AuthenticationResult.IdToken --output text 2>/dev/null); unset PASS
{ [ -z "$TOKEN" ] || [ "$TOKEN" = "None" ]; } && { echo "Sign-in failed"; exit 1; }

PASSED=0; FAILED=0; STATUS=""; BASE="$API_URL"
BODY="$(mktemp)"; BIG="$(mktemp)"; trap 'rm -f "$BODY" "$BIG"' EXIT
pass() { PASSED=$((PASSED + 1)); printf '  PASS  %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL  %s\n        %s\n' "$1" "$(head -c 200 "$BODY")"; }
info() { printf '  INFO  %s\n' "$1"; }
check()     { [ "$STATUS" = "$2" ] && pass "$1 ($STATUS)" || fail "$1 (expected $2, got $STATUS)"; }
check_any() { case " $2 " in *" $STATUS "*) pass "$1 ($STATUS)";; *) fail "$1 (expected one of: $2, got $STATUS)";; esac; }
field() { python3 -c "import json;print(json.load(open('$BODY')).get('$1',''))"; }

call() {  # call METHOD PATH [JSON]
  local tries=0 args
  while :; do
    args=(-s -o "$BODY" -w '%{http_code}' -X "$1" "$BASE$2" -H "Authorization: Bearer $TOKEN")
    [ -n "${3:-}" ] && args+=(-H 'Content-Type: application/json' -d "$3")
    STATUS="$(curl "${args[@]}")"
    [ "$STATUS" = 429 ] && [ "$tries" -lt 6 ] && { tries=$((tries + 1)); sleep 2; continue; }
    break
  done; sleep 0.4
}
call_file() {  # call_file METHOD PATH FILE
  STATUS="$(curl -s -o "$BODY" -w '%{http_code}' -X "$1" "$BASE$2" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary "@$3")"; sleep 0.4
}
rej() {  # rej DESCRIPTION METHOD PATH [JSON]   expects 400/422; removes anything wrongly created
  call "$2" "$3" "${4:-}"; check_any "$1" "400 422"
  if [ "$STATUS" = 201 ]; then
    local id; id="$(field id)"
    case "$3" in /orgs) call DELETE "/orgs/$id";; *) call DELETE "$3/$id";; esac
  fi
}
long() { python3 -c "print('a'*$1)"; }

echo "Setup"
call POST /orgs '{"name":"Validation Test Org"}'; check "create org" 201
ORG="$(field id)"; [ -z "$ORG" ] && { echo "No org ID; stopping."; exit 1; }
call POST "/orgs/$ORG/projects" '{"name":"V project"}'; check "create project" 201
PID="$(field id)"
P="/orgs/$ORG/projects"; T="$P/$PID/tasks"

echo; echo "1a. Organizations"
rej "empty object" POST /orgs '{}'
rej "empty name" POST /orgs '{"name":""}'
rej "blank name" POST /orgs '{"name":"   "}'
rej "name of 101 characters" POST /orgs "{\"name\":\"$(long 101)\"}"
rej "name is a number" POST /orgs '{"name":123}'
rej "name is null" POST /orgs '{"name":null}'
rej "name is a list" POST /orgs '{"name":["a"]}'
rej "unknown field" POST /orgs '{"name":"x","admin_count":99}'
rej "malformed JSON" POST /orgs '{bad'
rej "no body at all" POST /orgs

echo; echo "1b. Projects, tasks, members"
rej "project name of 101 characters" POST "$P" "{\"name\":\"$(long 101)\"}"
rej "project description of 1001 characters" POST "$P" "{\"name\":\"x\",\"description\":\"$(long 1001)\"}"
rej "status in the create body" POST "$P" '{"name":"x","status":"archived"}'
rej "empty project update" PATCH "$P/$PID" '{}'
rej "project name set to null" PATCH "$P/$PID" '{"name":null}'
rej "project status bogus" PATCH "$P/$PID" '{"status":"bogus"}'
rej "task title of 201 characters" POST "$T" "{\"title\":\"$(long 201)\"}"
rej "task description of 2001 characters" POST "$T" "{\"title\":\"x\",\"description\":\"$(long 2001)\"}"
rej "task owner is not an email" POST "$T" '{"title":"x","owner":"notanemail"}'
rej "task owner is not a member" POST "$T" '{"title":"x","owner":"stranger@example.com"}'
rej "task status bogus" POST "$T" '{"title":"x","status":"bogus"}'
rej "task due date is impossible" POST "$T" '{"title":"x","due_date":"2026-13-45"}'
rej "task due date is text" POST "$T" '{"title":"x","due_date":"tomorrow"}'
rej "task created as approved" POST "$T" '{"title":"x","approval_state":"approved"}'
call POST "$T" '{"title":"valid","due_date":"2026-12-31"}'; check "a valid task is accepted" 201
TID="$(field id)"
rej "empty task update" PATCH "$T/$TID" '{}'
rej "task approval_state through PATCH" PATCH "$T/$TID" '{"approval_state":"approved"}'
rej "task title set to null" PATCH "$T/$TID" '{"title":null}'
rej "member email invalid" POST "/orgs/$ORG/members" '{"email":"nope","role":"member"}'
rej "member role invalid" POST "/orgs/$ORG/members" "{\"email\":\"$TEST_EMAIL\",\"role\":\"owner\"}"
call POST "/orgs/$ORG/members" "{\"email\":\"nobody-$RANDOM@example.com\",\"role\":\"member\"}"
check "unregistered email" 404

echo; echo "1c. Path and query parameters"
call GET "$P/not-a-uuid";                      check_any "project ID is not a UUID" "400 422"
call GET "$T/not-a-uuid";                      check_any "task ID is not a UUID" "400 422"
call GET "$P/$PID/tasks/00000000-0000-0000-0000-000000000000"; check "unknown task UUID" 404
call GET "$P?limit=0";                         check "limit=0" 422
call GET "$P?limit=101";                       check "limit=101" 422
call GET "$P?limit=abc";                       check "limit=abc" 422
call GET "$P?limit=100";                       check "limit=100 is accepted" 200
call GET "$P?cursor=nope";                     check "cursor with the wrong prefix" 422
call GET "$P?cursor=$(long 201)";              check "cursor longer than 200" 422
call GET "/orgs/$ORG/audit?action=Bad%20Action!"; check "audit action filter with bad characters" 422

echo; echo "1d. Hostile text is stored as plain text and returned unchanged"
for payload in "<img src=x onerror=alert(1)>" "'; DROP TABLE x; --" '{"$ne":null}' "日本語 🚀 ñ"; do
  json="$(python3 -c 'import json,sys;print(json.dumps({"name":sys.argv[1]}))' "$payload")"
  call POST "$P" "$json"
  if [ "$STATUS" = 201 ]; then
    got="$(field name)"; id="$(field id)"
    [ "$got" = "$payload" ] && pass "round trip: $payload" || fail "text changed: '$got'"
    call DELETE "$P/$id"
  else
    fail "text '$payload' was refused ($STATUS)"
  fi
done
call POST "$P" '{"name":"line1\nline2"}'
if [ "$STATUS" = 201 ]; then info "newline in a name is accepted (known gap, see the unit xfail)"; call DELETE "$P/$(field id)"
else pass "newline in a name is refused ($STATUS)"; fi

echo; echo "1e. Large body, direct to the API"
python3 -c "import json;print(json.dumps({'name':'a'*20000}))" > "$BIG"
call_file POST "$P" "$BIG"; check_any "20 KB name is refused by validation" "400 413 422"

echo; echo "2. Through CloudFront and the WAF"
if [ -z "$PROTECTED" ] || [ "$PROTECTED" = "None" ]; then
  info "ApiProtectedUrl not found: WAF section skipped"
else
  BASE="$PROTECTED"
  call GET /orgs;                              check "normal request passes the WAF" 200
  call POST "$P" '{"name":"via waf"}';         check "normal write passes the WAF" 201
  [ "$STATUS" = 201 ] && call DELETE "$P/$(field id)"
  call_file POST "$P" "$BIG"
  check "20 KB body is blocked by the WAF (direct URL said 422)" 403
  call POST "$P" '{"name":"<script>alert(1)</script>"}'
  check "XSS in a body is blocked by the WAF" 403
  [ "$STATUS" = 201 ] && call DELETE "$P/$(field id)"
  call GET "/orgs?q=%27%20OR%201%3D1%20--"
  check_any "SQL-style query string (managed rules may allow it)" "200 403"
  info "a task description that really contains <script> is also blocked: a WAF false positive"
  BASE="$API_URL"
fi

echo; echo "Cleanup"
call DELETE "$T/$TID";                   check "delete task" 204
call DELETE "$P/$PID";                   check "delete project" 204
call DELETE "/orgs/$ORG";                check "delete org" 204

echo; echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]