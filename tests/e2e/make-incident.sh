#!/usr/bin/env bash
# make-incident.sh - creates an org (A admin, C reviewer), makes 6 forbidden writes
# as C so the detector raises "repeated_authz_failures", and KEEPS the org so the
# incident shows on the Security incidents page. Delete the org afterwards (see end).
set -uo pipefail
STACK=sam-fastapi; REGION=eu-north-1
: "${TEST_EMAIL:?Set TEST_EMAIL (admin)}"
: "${TEST_EMAIL_C:?Set TEST_EMAIL_C (reviewer)}"

out() { aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
  --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
API_URL="$(out ApiUrl)"; API_URL="${API_URL%/}"; CLIENT_ID="$(out UserPoolClientId)"
INC_TABLE="$(out IncidentTableName)"

sign_in() {
  local pass token
  read -rsp "Password for $1: " pass >&2; echo >&2
  token=$(aws cognito-idp initiate-auth --region "$REGION" --client-id "$CLIENT_ID" \
    --auth-flow USER_PASSWORD_AUTH --auth-parameters USERNAME="$1",PASSWORD="$pass" \
    --query AuthenticationResult.IdToken --output text 2>/dev/null); unset pass
  { [ -z "$token" ] || [ "$token" = "None" ]; } && { echo "Sign-in failed for $1" >&2; return 1; }
  echo "$token"
}
TOKEN_A="$(sign_in "$TEST_EMAIL")" || exit 1
TOKEN_C="$(sign_in "$TEST_EMAIL_C")" || exit 1

BODY="$(mktemp)"; trap 'rm -f "$BODY"' EXIT
call() { curl -s -o "$BODY" -w '%{http_code}' -X "$1" "$API_URL$2" -H "Authorization: Bearer $3" \
  -H 'Content-Type: application/json' ${4:+-d "$4"}; }
field() { python3 -c "import json;print(json.load(open('$BODY')).get('$1',''))"; }
START="$(date -u +%Y-%m-%dT%H:%M:%S)"

call POST /orgs "$TOKEN_A" '{"name":"Incident Page Test"}' >/dev/null; ORG="$(field id)"
[ -z "$ORG" ] && { echo "Could not create the org"; exit 1; }
call POST "/orgs/$ORG/members" "$TOKEN_A" "{\"email\":\"$TEST_EMAIL_C\",\"role\":\"reviewer\"}" >/dev/null
echo "Org: $ORG"

echo "Reviewer makes 6 forbidden writes..."
for i in 1 2 3 4 5 6; do call POST "/orgs/$ORG/projects" "$TOKEN_C" '{"name":"nope"}' >/dev/null; sleep 1; done

echo "Waiting for the detector (up to 90 s)..."
for i in $(seq 1 18); do
  n="$(aws dynamodb query --region "$REGION" --table-name "$INC_TABLE" \
    --key-condition-expression "PK = :p AND SK >= :s" \
    --filter-expression "org_id = :o" \
    --expression-attribute-values "{\":p\":{\"S\":\"INCIDENT\"},\":s\":{\"S\":\"$START\"},\":o\":{\"S\":\"$ORG\"}}" \
    --query Count --output text 2>/dev/null)"
  [ "${n:-0}" -ge 1 ] && break; sleep 5
done
echo "Incidents for this org: ${n:-0}"
echo
echo "Now open the app as $TEST_EMAIL, switch to 'Incident Page Test', and open Security incidents."
echo "Check your inbox for a [MEDIUM] repeated_authz_failures email."
echo
echo "When done, delete it with:"
echo "  ORG=$ORG ./tests/e2e/make-incident.sh cleanup   (or delete it in the app)"