#!/usr/bin/env bash
# test-config.sh - triggers the AWS Config rules and prints their evaluations.
# Read-only apart from asking Config to re-evaluate. Needs no login.

set -uo pipefail
REGION=eu-north-1
RULES=(saas-dev-s3-public-access saas-dev-s3-encryption
       saas-dev-cloudtrail-enabled saas-dev-cloudtrail-log-validation)

PASSED=0; FAILED=0
ok()  { PASSED=$((PASSED + 1)); echo "  PASS  $1"; }
bad() { FAILED=$((FAILED + 1)); echo "  FAIL  $1"; }

echo "Recorder"
rec="$(aws configservice describe-configuration-recorder-status --region "$REGION" \
  --query 'ConfigurationRecordersStatus[0].recording' --output text 2>/dev/null)"
[ "$rec" = "True" ] && ok "Config is recording" || bad "recorder not recording ($rec)"

echo
echo "Triggering evaluation (a rule can only be re-run every so often, errors here are harmless)"
aws configservice start-config-rules-evaluation --region "$REGION" \
  --config-rule-names "${RULES[@]}" >/dev/null 2>&1 || true

echo
echo "Evaluations (waiting up to 10 minutes for the first results)"
for rule in "${RULES[@]}"; do
  state=""
  for i in $(seq 1 30); do
    state="$(aws configservice describe-compliance-by-config-rule --region "$REGION" \
      --config-rule-names "$rule" \
      --query 'ComplianceByConfigRules[0].Compliance.ComplianceType' --output text 2>/dev/null)"
    case "$state" in COMPLIANT|NON_COMPLIANT) break;; esac
    sleep 20
  done
  if [ "$state" = "COMPLIANT" ]; then
    ok "$rule: COMPLIANT"
  else
    bad "$rule: ${state:-no result}"
    aws configservice get-compliance-details-by-config-rule --region "$REGION" \
      --config-rule-name "$rule" --compliance-types NON_COMPLIANT \
      --query 'EvaluationResults[].EvaluationResultIdentifier.EvaluationResultQualifier.ResourceId' \
      --output text 2>/dev/null | tr '\t' '\n' | sed 's/^/        non-compliant: /'
  fi
done

echo
echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]