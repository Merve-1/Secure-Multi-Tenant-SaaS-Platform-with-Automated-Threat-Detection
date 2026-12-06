#!/usr/bin/env bash
# demo-incidents.sh - raises one incident of each kind on the DEPLOYED stack and
# lists them. Uses A (admin) and C (reviewer). Expect THREE emails.
#   TEST_EMAIL=a@x.com TEST_EMAIL_C=c@x.com ./tests/e2e/demo-incidents.sh
# Re-running within 10 minutes: the probe incident is deduplicated (same user,
# same window), so only two new emails arrive. That is the dedupe working.

set -uo pipefail
STACK=sam-fastapi; REGION=eu-north-1
: "${TEST_EMAIL:?Set TEST_EMAIL (user A, admin)}"
: "${TEST_EMAIL_C:?Set TEST_EMAIL_C (user C, reviewer)}"

out() { aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
  --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
API_URL="$(out ApiUrl)"; API_URL="${API_URL%/}"; CLIENT_ID="$(out UserPoolClientId)"
INC_TABLE="$(out IncidentTableName)"
[ -z "$INC_TABLE" ] || [ "$INC_TABLE" = "None" ] && { echo "IncidentTableName not found."; exit 1; }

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
SUB_C="$(python3 - "$TOKEN_C" <<'PY'
import sys, json, base64
p = sys.argv[1].split('.')[1]; p += '=' * (-len(p) % 4)
print(json.loads(base64.urlsafe_b64decode(p))['sub'])
PY
)"
BODY="$(mktemp)"; trap 'rm -f "$BODY"' EXIT
call() { curl -s -o "$BODY" -w '%{http_code}' -X "$1" "$API_URL$2" -H "Authorization: Bearer $3" \
  -H 'Content-Type: application/json' ${4:+-d "$4"}; }
field() { python3 -c "import json;print(json.load(open('$BODY')).get('$1',''))"; }
START="$(date -u +%Y-%m-%dT%H:%M:%S)"

echo "1. Repeated authorization failures (reviewer makes 6 forbidden writes)"
c="$(call POST /orgs "$TOKEN_A" '{"name":"Incident Demo Org"}')"; ORG="$(field id)"
[ "$c" = 201 ] || { echo "  could not create the org ($c)"; exit 1; }
call POST "/orgs/$ORG/members" "$TOKEN_A" "{\"email\":\"$TEST_EMAIL_C\",\"role\":\"reviewer\"}" >/dev/null
for i in 1 2 3 4 5 6; do call POST "/orgs/$ORG/projects" "$TOKEN_C" '{"name":"nope"}' >/dev/null; sleep 1; done
echo "   sent"

echo "2. Cross-tenant probing (reviewer asks for 3 organizations that are not theirs)"
for i in 1 2 3; do
  call GET "/orgs/org-$(python3 -c 'import secrets;print(secrets.token_hex(8))')" "$TOKEN_C" >/dev/null; sleep 1
done
echo "   sent"

echo "3. Synthetic security event (high severity, as GuardDuty would send it)"
ID="demo-$(date +%s)"
ENTRIES="$(python3 - "$ID" <<'PY'
import json, sys
d = {"id": sys.argv[1], "type": "UnauthorizedAccess:IAMUser/DemoFinding", "severity": 8.0,
     "title": "Demo finding raised by demo-incidents.sh",
     "resource": {"resourceType": "AccessKey"}, "service": {"count": 1}}
print(json.dumps([{"Source": "saas.synthetic", "DetailType": "GuardDuty Finding",
                   "Detail": json.dumps(d)}]))
PY
)"
aws events put-events --region "$REGION" --entries "$ENTRIES" --query FailedEntryCount --output text
echo "   sent"

echo; echo "Waiting for the pipeline (up to 90 seconds)"
for i in $(seq 1 18); do
  n="$(aws dynamodb query --region "$REGION" --table-name "$INC_TABLE" \
    --key-condition-expression "PK = :p AND SK >= :s" \
    --expression-attribute-values "{\":p\":{\"S\":\"INCIDENT\"},\":s\":{\"S\":\"$START\"}}" \
    --query Count --output text 2>/dev/null)"
  [ "${n:-0}" -ge 3 ] && break; sleep 5
done

echo; echo "Incidents created since $START (newest first)"
aws dynamodb query --region "$REGION" --table-name "$INC_TABLE" \
  --key-condition-expression "PK = :p AND SK >= :s" \
  --expression-attribute-values "{\":p\":{\"S\":\"INCIDENT\"},\":s\":{\"S\":\"$START\"}}" \
  --no-scan-index-forward --output json > "$BODY"
python3 - "$BODY" <<'PY'
import json, sys
items = json.load(open(sys.argv[1])).get("Items", [])
def g(i, k):
    return next(iter(i.get(k, {"S": "-"}).values()))
if not items:
    print("  none yet: check /saas/dev/detector and /saas/dev/security-events")
    sys.exit(1)
for i in items:
    print(f"  [{g(i, 'severity').upper():6s}] {g(i, 'rule')}")
    print(f"           {g(i, 'summary')}")
    print(f"           created {g(i, 'created_at')}  status {g(i, 'status')}  count {g(i, 'count')}")
kinds = {g(i, "rule").split(":")[0] for i in items}
print()
for want, label in (("repeated_authz_failures", "authz burst"),
                    ("cross_tenant_probes", "cross-tenant probes"),
                    ("synthetic", "synthetic event")):
    print(("  PASS  " if want in kinds else "  MISSING  ") + label)
PY
echo; echo "Cleanup (audit records and incidents are kept on purpose)"
call DELETE "/orgs/$ORG/members/$SUB_C" "$TOKEN_A" >/dev/null
c="$(call DELETE "/orgs/$ORG" "$TOKEN_A")"; echo "  delete org: $c"
echo; echo "Check your inbox: [MEDIUM] repeated_authz_failures, [HIGH] cross_tenant_probes, [HIGH] synthetic:..."