#!/usr/bin/env bash
# test-alarms.sh - checks the alarms exist, forces one to prove the email path,
# and makes the detector fail one record to prove the failure alarm fires.
# Needs no login. Uses your AWS CLI permissions.

set -uo pipefail
STACK=sam-fastapi; REGION=eu-north-1
ALARMS=(saas-dev-fastapi-errors saas-dev-members-errors saas-dev-detector-errors
        saas-dev-security-events-errors saas-dev-api-5xx saas-dev-detector-iterator-age
        saas-dev-detector-failed-records saas-dev-audit-write-failures)

PASSED=0; FAILED=0
pass() { PASSED=$((PASSED + 1)); echo "  PASS  $1"; }
fail() { FAILED=$((FAILED + 1)); echo "  FAIL  $1"; }
state() { aws cloudwatch describe-alarms --region "$REGION" --alarm-names "$1" \
  --query 'MetricAlarms[0].StateValue' --output text 2>/dev/null; }

echo "Alarms exist and notify the topic"
for a in "${ALARMS[@]}"; do
  actions="$(aws cloudwatch describe-alarms --region "$REGION" --alarm-names "$a" \
    --query 'MetricAlarms[0].AlarmActions[0]' --output text 2>/dev/null)"
  case "$actions" in
    arn:aws:sns:*) pass "$a ($(state "$a"))";;
    *) fail "$a is missing or has no SNS action";;
  esac
done

echo
echo "Force one alarm to prove the email path"
aws cloudwatch set-alarm-state --region "$REGION" --alarm-name saas-dev-api-5xx \
  --state-value ALARM --state-reason "test-alarms.sh: forced test" \
  && pass "saas-dev-api-5xx set to ALARM (check your inbox; it resets on its own)" \
  || fail "set-alarm-state failed"

echo
echo "Make the detector fail one record (a stream record with no NewImage)"
FN="$(aws cloudformation describe-stack-resource --stack-name "$STACK" --region "$REGION" \
  --logical-resource-id DetectorFunction \
  --query StackResourceDetail.PhysicalResourceId --output text)"
OUT="$(mktemp)"; trap 'rm -f "$OUT"' EXIT
aws lambda invoke --region "$REGION" --function-name "$FN" --cli-binary-format raw-in-base64-out \
  --payload '{"Records":[{"eventName":"INSERT","dynamodb":{"SequenceNumber":"1"}}]}' \
  "$OUT" >/dev/null 2>&1
if grep -q '"itemIdentifier"' "$OUT"; then
  pass "detector reported the record as failed"
else
  fail "unexpected detector response: $(head -c 200 "$OUT")"
fi

echo "  waiting up to 8 minutes for the failed-records alarm..."
s=""
for i in $(seq 1 48); do
  s="$(state saas-dev-detector-failed-records)"
  [ "$s" = "ALARM" ] && break
  sleep 10
done
[ "$s" = "ALARM" ] && pass "failed-records alarm fired" || fail "failed-records alarm is $s"

echo
echo "Check your inbox: two alarm emails (api-5xx and detector-failed-records)."
echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]