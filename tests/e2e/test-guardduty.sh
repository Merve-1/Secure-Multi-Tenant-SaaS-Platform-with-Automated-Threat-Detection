#!/usr/bin/env bash
# test-guardduty.sh - sends synthetic events and a real GuardDuty sample finding
# through EventBridge to the incident Lambda on the DEPLOYED stack.
# Needs no login. Uses your AWS CLI permissions.

set -uo pipefail
STACK=sam-fastapi; REGION=eu-north-1
SAMPLE_TYPE='Backdoor:EC2/C&CActivity.B!DNS'

INC_TABLE="$(aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
  --query "Stacks[0].Outputs[?OutputKey=='IncidentTableName'].OutputValue" --output text)"
if [ -z "$INC_TABLE" ] || [ "$INC_TABLE" = "None" ]; then echo "IncidentTableName not found. Deploy first."; exit 1; fi

PASSED=0; FAILED=0; BODY="$(mktemp)"; trap 'rm -f "$BODY"' EXIT
pass() { PASSED=$((PASSED + 1)); echo "  PASS  $1"; }
fail() { FAILED=$((FAILED + 1)); echo "  FAIL  $1"; }

send_event() {  # send_event ID SEVERITY
  local entries failed
  entries="$(python3 - "$1" "$2" <<'PY'
import json, sys
fid, sev = sys.argv[1], float(sys.argv[2])
detail = {"id": fid, "type": "Backdoor:EC2/C&CActivity.B!DNS", "severity": sev,
          "title": "Synthetic test finding", "resource": {"resourceType": "Instance"},
          "service": {"count": 1}}
print(json.dumps([{"Source": "saas.synthetic", "DetailType": "GuardDuty Finding",
                   "Detail": json.dumps(detail)}]))
PY
)"
  failed="$(aws events put-events --region "$REGION" --entries "$entries" \
    --query FailedEntryCount --output text 2>&1)"
  [ "$failed" = "0" ]
}

matching() {  # matching id FINDING_ID | matching rule RULE SINCE  -> number of incidents
  aws dynamodb query --region "$REGION" --table-name "$INC_TABLE" \
    --key-condition-expression "PK = :p" \
    --expression-attribute-values '{":p":{"S":"INCIDENT"}}' --no-scan-index-forward \
    --max-items 200 > "$BODY" 2>&1
  python3 - "$BODY" "$1" "$2" "${3:-}" <<'PY'
import json, sys
body, kind, value, since = sys.argv[1:5]
try:
    items = json.load(open(body)).get("Items", [])
except Exception:
    print(-1); raise SystemExit
def ids(i):
    return [x.get("S") for x in i.get("request_ids", {}).get("L", [])]
if kind == "id":
    print(sum(1 for i in items if value in ids(i)))
else:
    print(sum(1 for i in items if i.get("rule", {}).get("S") == value
              and i.get("created_at", {}).get("S", "") >= since))
PY
}

RUN="synthetic-$(date +%s)"

echo "Synthetic event (high severity)"
send_event "$RUN-a" 8.0 && pass "event accepted by EventBridge" || fail "put-events failed"
n=0
for i in $(seq 1 12); do n="$(matching id "$RUN-a")"; [ "$n" -ge 1 ] && break; sleep 5; done
[ "$n" = 1 ] && pass "one incident was created" || fail "expected 1 incident, found $n"

echo; echo "Same event again must be deduplicated"
send_event "$RUN-a" 8.0 >/dev/null
sleep 20
n="$(matching id "$RUN-a")"
[ "$n" = 1 ] && pass "still one incident" || fail "expected 1 incident, found $n"

echo; echo "Low severity must be filtered out by the rule"
send_event "$RUN-low" 2.0 >/dev/null
sleep 20
n="$(matching id "$RUN-low")"
[ "$n" = 0 ] && pass "no incident for severity 2" || fail "expected 0 incidents, found $n"

echo; echo "Real GuardDuty sample finding"
DETECTOR="$(aws guardduty list-detectors --region "$REGION" --query 'DetectorIds[0]' --output text 2>/dev/null)"
if [ -z "$DETECTOR" ] || [ "$DETECTOR" = "None" ]; then
  fail "no GuardDuty detector found"
else
  pass "GuardDuty detector is enabled"
  SINCE="$(date -u +%Y-%m-%dT%H:%M:%S)"
  aws guardduty create-sample-findings --region "$REGION" --detector-id "$DETECTOR" \
    --finding-types "$SAMPLE_TYPE" >/dev/null 2>&1 \
    && pass "sample finding requested" || fail "create-sample-findings failed"
  echo "  waiting up to 5 minutes for GuardDuty to publish it..."
  n=0
  for i in $(seq 1 30); do n="$(matching rule "sample:$SAMPLE_TYPE" "$SINCE")"; [ "$n" -ge 1 ] && break; sleep 10; done
  [ "$n" -ge 1 ] && pass "sample finding became an incident" \
    || fail "no incident from the sample (see the notes about sample delivery)"
fi

echo; echo "Check your inbox: one [HIGH] synthetic email and one [HIGH] sample email."
echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]