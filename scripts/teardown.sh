#!/usr/bin/env bash
# teardown.sh - deletes the whole project from AWS to stop all cost.
#   ./scripts/teardown.sh            plan, confirm, delete
#   ./scripts/teardown.sh --dry-run  only list what exists, delete nothing
#
# Optional environment variables:
#   KEEP_DATA=1          keep the retained tables and buckets (audit, incidents,
#                        CloudTrail logs, Config snapshots). Small ongoing cost.
#   DELETE_SAM_BUCKET=1  also delete the shared SAM deploy bucket and its stack.
#                        Other SAM projects in this account use it too.
#
# Needs the project venv (boto3): source .venv/bin/activate
# It never touches budgets that are not part of this project (such as "PaaS Project Budget").

set -uo pipefail
MAIN_STACK=sam-fastapi;        MAIN_REGION=eu-north-1
WAF_STACK=sam-fastapi-waf;     WAF_REGION=us-east-1
BUDGET_STACK=sam-fastapi-budget; BUDGET_REGION=us-east-1
SAM_STACK=aws-sam-cli-managed-default
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
KEEP_DATA="${KEEP_DATA:-0}"; DELETE_SAM_BUCKET="${DELETE_SAM_BUCKET:-0}"

python3 -c "import boto3" 2>/dev/null || { echo "boto3 not found. Run: source .venv/bin/activate"; exit 1; }
ACCOUNT="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)" \
  || { echo "AWS credentials are not working."; exit 1; }

say()  { printf '\n== %s\n' "$1"; }
have_stack() { aws cloudformation describe-stacks --stack-name "$1" --region "$2" >/dev/null 2>&1; }
bucket_exists() { aws s3api head-bucket --bucket "$1" >/dev/null 2>&1; }
table_exists() { aws dynamodb describe-table --table-name "$1" --region "$MAIN_REGION" >/dev/null 2>&1; }
physical_id() {  # physical_id LOGICAL_ID  (from the main stack)
  aws cloudformation describe-stack-resources --stack-name "$MAIN_STACK" --region "$MAIN_REGION" \
    --query "StackResources[?LogicalResourceId=='$1'].PhysicalResourceId" --output text 2>/dev/null
}

empty_bucket() {  # deletes every object, version and delete marker
  python3 - "$1" <<'PY'
import sys, boto3
from botocore.exceptions import ClientError
try:
    boto3.resource("s3").Bucket(sys.argv[1]).object_versions.delete()
except ClientError as exc:
    print("   could not empty bucket:", exc); sys.exit(1)
PY
}

delete_stack() {  # delete_stack NAME REGION
  have_stack "$1" "$2" || { echo "   $1: not found (already gone)"; return 0; }
  echo "   deleting $1 in $2 (CloudFront can take 15-30 minutes)..."
  aws cloudformation delete-stack --stack-name "$1" --region "$2"
  if aws cloudformation wait stack-delete-complete --stack-name "$1" --region "$2" 2>/dev/null; then
    echo "   $1: deleted"; return 0
  fi
  echo "   $1: DELETE FAILED. Resources that could not be deleted:"
  aws cloudformation describe-stack-events --stack-name "$1" --region "$2" \
    --query "StackEvents[?ResourceStatus=='DELETE_FAILED'].[LogicalResourceId,ResourceStatusReason]" \
    --output text | sed 's/^/        /'
  return 1
}

# ---------------------------------------------------------------- 1. find everything
say "Account $ACCOUNT. Looking up what exists"
SITE_BUCKET=""; TRAIL_BUCKET=""; CONFIG_BUCKET=""; AUDIT_TABLE=""; INCIDENT_TABLE=""
if have_stack "$MAIN_STACK" "$MAIN_REGION"; then
  SITE_BUCKET="$(physical_id SiteBucket)"
  TRAIL_BUCKET="$(physical_id TrailBucket)"
  CONFIG_BUCKET="$(physical_id ConfigBucket)"
  AUDIT_TABLE="$(physical_id AuditTable)"
  INCIDENT_TABLE="$(physical_id IncidentTable)"
fi
SAM_BUCKET="$(aws cloudformation describe-stack-resources --stack-name "$SAM_STACK" \
  --region "$MAIN_REGION" --query "StackResources[?ResourceType=='AWS::S3::Bucket'].PhysicalResourceId" \
  --output text 2>/dev/null)"

for s in "$MAIN_STACK:$MAIN_REGION" "$WAF_STACK:$WAF_REGION" "$BUDGET_STACK:$BUDGET_REGION"; do
  have_stack "${s%%:*}" "${s##*:}" && echo "   stack   ${s%%:*} (${s##*:})" || echo "   stack   ${s%%:*}: not found"
done
for b in "$SITE_BUCKET" "$TRAIL_BUCKET" "$CONFIG_BUCKET"; do
  [ -n "$b" ] && [ "$b" != None ] && echo "   bucket  $b"
done
for t in "$AUDIT_TABLE" "$INCIDENT_TABLE"; do
  [ -n "$t" ] && [ "$t" != None ] && echo "   table   $t"
done
[ "$DELETE_SAM_BUCKET" = 1 ] && [ -n "$SAM_BUCKET" ] && echo "   SAM deploy bucket $SAM_BUCKET and stack $SAM_STACK"
[ "$KEEP_DATA" = 1 ] && echo "   KEEP_DATA=1: retained tables and buckets will be left in place"

[ "$DRY" = 1 ] && { echo; echo "Dry run: nothing was deleted."; exit 0; }

# ---------------------------------------------------------------- 2. confirm
echo
echo "This permanently deletes the resources above, including all users, data,"
echo "audit history and logs. It cannot be undone."
read -rp "Type the account ID ($ACCOUNT) to continue: " answer
[ "$answer" = "$ACCOUNT" ] || { echo "Not confirmed. Nothing was deleted."; exit 1; }

FAIL=0

# ---------------------------------------------------------------- 3. main stack
say "1. Empty the website bucket (a non-empty bucket blocks stack deletion)"
if [ -n "$SITE_BUCKET" ] && [ "$SITE_BUCKET" != None ] && bucket_exists "$SITE_BUCKET"; then
  empty_bucket "$SITE_BUCKET" && echo "   emptied $SITE_BUCKET" || FAIL=1
else echo "   nothing to empty"; fi

say "2. Main stack (API, Lambdas, Cognito, CloudFront, tables, alarms, trail, Config, GuardDuty)"
delete_stack "$MAIN_STACK" "$MAIN_REGION" || FAIL=1

# ---------------------------------------------------------------- 4. WAF and budget
say "3. WAF stack (must go after the main stack, the distribution used it)"
delete_stack "$WAF_STACK" "$WAF_REGION" || FAIL=1

say "4. Budget stack"
delete_stack "$BUDGET_STACK" "$BUDGET_REGION" || FAIL=1

# ---------------------------------------------------------------- 5. retained resources
say "5. Resources the stack keeps on purpose"
if [ "$KEEP_DATA" = 1 ]; then
  echo "   skipped (KEEP_DATA=1)"
else
  for b in "$TRAIL_BUCKET" "$CONFIG_BUCKET"; do
    [ -n "$b" ] && [ "$b" != None ] || continue
    if bucket_exists "$b"; then
      echo "   emptying and deleting $b ..."
      if empty_bucket "$b" && aws s3api delete-bucket --bucket "$b" --region "$MAIN_REGION"; then
        echo "   deleted $b"
      else FAIL=1; fi
    else echo "   $b: already gone"; fi
  done
  for t in "$AUDIT_TABLE" "$INCIDENT_TABLE"; do
    [ -n "$t" ] && [ "$t" != None ] || continue
    if table_exists "$t"; then
      aws dynamodb delete-table --table-name "$t" --region "$MAIN_REGION" >/dev/null \
        && echo "   deleted table $t" || FAIL=1
    else echo "   $t: already gone (it had no Retain policy)"; fi
  done
fi

# ---------------------------------------------------------------- 6. SAM bucket (optional)
if [ "$DELETE_SAM_BUCKET" = 1 ]; then
  say "6. SAM deploy bucket and its stack"
  if [ -n "$SAM_BUCKET" ] && bucket_exists "$SAM_BUCKET"; then
    empty_bucket "$SAM_BUCKET" || FAIL=1
  fi
  delete_stack "$SAM_STACK" "$MAIN_REGION" || FAIL=1
else
  say "6. SAM deploy bucket kept (set DELETE_SAM_BUCKET=1 to remove it)"
fi

# ---------------------------------------------------------------- 7. verify
say "7. What is left"
left=0
for s in "$MAIN_STACK:$MAIN_REGION" "$WAF_STACK:$WAF_REGION" "$BUDGET_STACK:$BUDGET_REGION"; do
  have_stack "${s%%:*}" "${s##*:}" && { echo "   STILL EXISTS stack ${s%%:*}"; left=1; }
done
tables="$(aws dynamodb list-tables --region "$MAIN_REGION" --query "TableNames[?starts_with(@, 'saas-dev')]" --output text)"
[ -n "$tables" ] && { echo "   STILL EXISTS tables: $tables"; left=1; }
buckets="$(aws s3api list-buckets --query "Buckets[?starts_with(Name, 'sam-fastapi')].Name" --output text)"
[ -n "$buckets" ] && { echo "   STILL EXISTS buckets: $buckets"; left=1; }
det="$(aws guardduty list-detectors --region "$MAIN_REGION" --query 'DetectorIds' --output text)"
[ -n "$det" ] && { echo "   STILL EXISTS GuardDuty detector: $det"; left=1; }
rec="$(aws configservice describe-configuration-recorders --region "$MAIN_REGION" --query 'ConfigurationRecorders[].name' --output text)"
[ -n "$rec" ] && { echo "   STILL EXISTS Config recorder: $rec"; left=1; }
trail="$(aws cloudtrail describe-trails --region "$MAIN_REGION" --trail-name-list saas-dev-trail --query 'trailList[].Name' --output text 2>/dev/null)"
[ -n "$trail" ] && [ "$trail" != None ] && { echo "   STILL EXISTS trail: $trail"; left=1; }
acls="$(aws wafv2 list-web-acls --scope CLOUDFRONT --region us-east-1 --query "WebACLs[?starts_with(Name,'saas-dev')].Name" --output text)"
[ -n "$acls" ] && { echo "   STILL EXISTS web ACL: $acls"; left=1; }
logs="$(aws logs describe-log-groups --region "$MAIN_REGION" --log-group-name-prefix /saas/dev --query 'logGroups[].logGroupName' --output text)"
[ -n "$logs" ] && { echo "   STILL EXISTS log groups: $logs"; left=1; }
[ "$left" = 0 ] && echo "   nothing from this project remains"

echo
if [ "$FAIL" = 0 ] && [ "$left" = 0 ]; then
  echo "Done. Billing for the days already used still appears on your next invoice."
else
  echo "Finished with problems: read the lines above, fix them, and run the script again."
  echo "It is safe to repeat: parts that are already gone are skipped."
  exit 1
fi