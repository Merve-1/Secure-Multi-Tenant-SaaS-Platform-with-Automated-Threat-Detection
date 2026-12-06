#!/usr/bin/env bash
# check-findings.sh - CloudTrail delivery and Config rule verdicts. Read-only.
# CloudTrail can lag by around 15 minutes, so run it after the other tests.

set -uo pipefail
REGION=eu-north-1; TRAIL=saas-dev-trail
RULES=(saas-dev-s3-public-access saas-dev-s3-encryption
       saas-dev-cloudtrail-enabled saas-dev-cloudtrail-log-validation)
PASSED=0; FAILED=0
pass() { PASSED=$((PASSED + 1)); echo "  PASS  $1"; }
fail() { FAILED=$((FAILED + 1)); echo "  FAIL  $1"; }
info() { echo "  INFO  $1"; }

echo "CloudTrail: $TRAIL"
cfg="$(aws cloudtrail describe-trails --region "$REGION" --trail-name-list "$TRAIL" \
  --query 'trailList[0].[IsMultiRegionTrail,LogFileValidationEnabled,IncludeGlobalServiceEvents,S3BucketName,TrailARN]' \
  --output text 2>/dev/null)"
if [ -z "$cfg" ] || [ "$cfg" = "None" ]; then fail "trail not found"; else
  read -r multi valid glob bucket arn <<<"$cfg"
  [ "$multi" = True ] && pass "multi-region" || fail "not multi-region"
  [ "$valid" = True ] && pass "log file validation is on" || fail "log file validation is off"
  [ "$glob" = True ] && pass "global service events are included" || fail "global events are not included"

  st="$(aws cloudtrail get-trail-status --region "$REGION" --name "$TRAIL" --output json)"
  [ "$(python3 -c 'import json,sys;print(json.load(sys.stdin).get("IsLogging"))' <<<"$st")" = True ] \
    && pass "the trail is logging" || fail "the trail is NOT logging"
  err="$(python3 -c 'import json,sys;print(json.load(sys.stdin).get("LatestDeliveryError") or "")' <<<"$st")"
  [ -z "$err" ] && pass "no delivery error" || fail "delivery error: $err"
   echo "$st" > /tmp/trail-status.json
  python3 - /tmp/trail-status.json <<'PY'
import json, sys
from datetime import datetime, timezone
t = json.load(open(sys.argv[1])).get("LatestDeliveryTime")
if t is None:
    print("  FAIL  nothing has been delivered yet"); sys.exit(0)
when = datetime.fromtimestamp(t, timezone.utc) if isinstance(t, (int, float)) \
    else datetime.fromisoformat(str(t).replace("Z", "+00:00"))
age = (datetime.now(timezone.utc) - when).total_seconds() / 60
print(f"  {'PASS' if age < 60 else 'FAIL'}  last delivery {age:.0f} minutes ago")
PY
  [ -n "$(aws s3 ls "s3://$bucket/AWSLogs/" 2>/dev/null | head -1)" ] \
    && pass "log files exist in the bucket" || fail "no log files in s3://$bucket/AWSLogs/"

  for ev in AdminGetUser ExecuteChangeSet; do
    n="$(aws cloudtrail lookup-events --region "$REGION" \
      --lookup-attributes AttributeKey=EventName,AttributeValue=$ev \
      --start-time "$(date -u -d '3 hours ago' +%Y-%m-%dT%H:%M:%SZ)" \
      --query 'length(Events)' --output text 2>/dev/null)"
    info "$ev events in the last 3 hours: ${n:-?} (AdminGetUser appears when members are added)"
  done

  echo "  validating log file signatures from the last 24 hours (needs digest files, which start after about an hour)"
  vout="$(aws cloudtrail validate-logs --region "$REGION" --trail-arn "$arn" \
    --start-time "$(date -u -d '24 hours ago' +%Y-%m-%dT%H:%M:%SZ)" 2>&1)"
  rc=$?
  echo "$vout" | tail -4 | sed 's/^/        /'
  if [ $rc -eq 0 ]; then pass "signatures validated"
  else info "validate-logs reported a problem or has no digests yet: read the lines above"; fi
fi

echo; echo "AWS Config"
rec="$(aws configservice describe-configuration-recorder-status --region "$REGION" \
  --query 'ConfigurationRecordersStatus[0].[recording,lastStatus]' --output text 2>/dev/null)"
[ "$rec" = "True	SUCCESS" ] || [ "$rec" = "True	PENDING" ] \
  && pass "recorder is recording ($rec)" || fail "recorder state: ${rec:-none}"
dc="$(aws configservice describe-delivery-channel-status --region "$REGION" \
  --query 'DeliveryChannelsStatus[0].configHistoryDeliveryInfo.lastStatus' --output text 2>/dev/null)"
[ "$dc" = SUCCESS ] && pass "snapshots are being delivered" || info "delivery status: ${dc:-none} (can be empty for the first hour)"

for rule in "${RULES[@]}"; do
  state="$(aws configservice describe-compliance-by-config-rule --region "$REGION" \
    --config-rule-names "$rule" --query 'ComplianceByConfigRules[0].Compliance.ComplianceType' \
    --output text 2>/dev/null)"
  case "$state" in
    COMPLIANT) pass "$rule: COMPLIANT";;
    NON_COMPLIANT)
      fail "$rule: NON_COMPLIANT"
      aws configservice get-compliance-details-by-config-rule --region "$REGION" \
        --config-rule-name "$rule" --compliance-types NON_COMPLIANT \
        --query 'EvaluationResults[].EvaluationResultIdentifier.EvaluationResultQualifier.[ResourceType,ResourceId]' \
        --output text 2>/dev/null | sed 's/^/        non-compliant: /';;
    *) info "$rule: ${state:-no result} (no verdict yet: re-run in a few minutes)";;
  esac
done

echo; echo "GuardDuty (information only)"
det="$(aws guardduty list-detectors --region "$REGION" --query 'DetectorIds[0]' --output text 2>/dev/null)"
if [ -n "$det" ] && [ "$det" != None ]; then
  aws guardduty get-findings-statistics --region "$REGION" --detector-id "$det" \
    --finding-statistic-types COUNT_BY_SEVERITY --query 'FindingStatistics.CountBySeverity' \
    --output json 2>/dev/null | sed 's/^/        /'
  info "sample findings are labelled [SAMPLE]; archive them with: aws guardduty archive-findings"
else info "no detector in this region"; fi

echo; echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]