#!/usr/bin/env bash
# iam-baseline-check.sh - verifies the least-privilege baseline on the DEPLOYED
# stack. Read-only: it never creates, changes or deletes anything.
#
#   ./scripts/iam-baseline-check.sh
#
# It checks: one role per function, no managed policies, no wildcards, what each
# role is and is NOT allowed to do (IAM policy simulator), encryption at rest,
# secrets, and root account hygiene. See docs/security/iam-baseline.md.
#
# Needs an AWS identity that may read IAM, Lambda, DynamoDB, S3, CloudWatch Logs
# and CloudFormation (an admin user in a personal learning account is fine).

set -uo pipefail
STACK=sam-fastapi
REGION=eu-north-1
export AWS_PAGER=""

PASSED=0; FAILED=0; WARNED=0
pass() { PASSED=$((PASSED + 1)); printf '  PASS  %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL  %s\n' "$1"; }
warn() { WARNED=$((WARNED + 1)); printf '  WARN  %s\n' "$1"; }
info() { printf '  info  %s\n' "$1"; }
section() { printf '\n== %s ==\n' "$1"; }

out() {
  aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text 2>/dev/null
}

ACCOUNT="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)"
if [ -z "$ACCOUNT" ] || [ "$ACCOUNT" = "None" ]; then
  echo "Cannot reach AWS. Check 'aws sts get-caller-identity' (and the system clock)."; exit 1
fi

API_ROLE="$(out ApiFunctionRoleName)"; MEMBERS_ROLE="$(out MembersFunctionRoleName)"
MAIN_TABLE="$(out TableName)"; AUDIT_TABLE="$(out AuditTableName)"
SITE_BUCKET="$(out SiteBucketName)"
for v in "$API_ROLE" "$MEMBERS_ROLE" "$MAIN_TABLE" "$AUDIT_TABLE"; do
  if [ -z "$v" ] || [ "$v" = "None" ]; then
    echo "Missing stack outputs (ApiFunctionRoleName, MembersFunctionRoleName, TableName,"
    echo "AuditTableName). Apply template-iam.yaml and template-audit.yaml, then sam deploy."
    exit 1
  fi
done

role_arn() { aws iam get-role --role-name "$1" --query Role.Arn --output text; }
table_arn() { aws dynamodb describe-table --region "$REGION" --table-name "$1" --query Table.TableArn --output text; }
API_ROLE_ARN="$(role_arn "$API_ROLE")"; MEMBERS_ROLE_ARN="$(role_arn "$MEMBERS_ROLE")"
MAIN_ARN="$(table_arn "$MAIN_TABLE")"; AUDIT_ARN="$(table_arn "$AUDIT_TABLE")"
POOL_ID="$(out UserPoolId)"
POOL_ARN="arn:aws:cognito-idp:$REGION:$ACCOUNT:userpool/$POOL_ID"
LOGS="arn:aws:logs:$REGION:$ACCOUNT:log-group"

# ---------------------------------------------------------------- one role each
section "One role per function"
FUNCTIONS="$(aws cloudformation list-stack-resources --stack-name "$STACK" --region "$REGION" \
  --query "StackResourceSummaries[?ResourceType=='AWS::Lambda::Function'].PhysicalResourceId" --output text)"
ROLES=""; COUNT=0
for fn in $FUNCTIONS; do
  arn="$(aws lambda get-function-configuration --region "$REGION" --function-name "$fn" --query Role --output text)"
  ROLES="$ROLES $arn"; COUNT=$((COUNT + 1))
  info "$fn -> ${arn##*/}"
done
UNIQUE="$(printf '%s\n' $ROLES | sort -u | wc -l)"
if [ "$COUNT" -gt 0 ] && [ "$COUNT" -eq "$UNIQUE" ]; then pass "$COUNT functions, $UNIQUE distinct roles"
else fail "$COUNT functions share $UNIQUE roles"; fi

# ------------------------------------------------------- policies on the roles
section "Policies on the roles"
for role in "$API_ROLE" "$MEMBERS_ROLE"; do
  attached="$(aws iam list-attached-role-policies --role-name "$role" --query 'length(AttachedPolicies)' --output text)"
  if [ "$attached" = "0" ]; then pass "$role: no managed policies attached"
  else fail "$role: $attached managed policies attached"; fi

  verdict="$(for p in $(aws iam list-role-policies --role-name "$role" --query PolicyNames --output text); do
      aws iam get-role-policy --role-name "$role" --policy-name "$p" --query PolicyDocument --output json
    done | python3 -c '
import json, sys
text, docs, dec = sys.stdin.read(), [], json.JSONDecoder()
i = 0
while i < len(text):
    if text[i] == "{":
        doc, end = dec.raw_decode(text, i); docs.append(doc); i = end
    else:
        i += 1
problems = []
for doc in docs:
    stmts = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
    for s in stmts:
        actions = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        resources = s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]]
        if any("*" in a for a in actions):
            problems.append("wildcard action " + ",".join(a for a in actions if "*" in a))
        if "*" in resources and not all(a.startswith("xray:") for a in actions):
            problems.append("wildcard resource for " + ",".join(actions))
print("; ".join(problems) if problems else "ok")
')"
  if [ "$verdict" = "ok" ]; then pass "$role: no wildcard actions, wildcard resource only for X-Ray"
  else fail "$role: $verdict"; fi
done

# ----------------------------------------------- what each role may and may not do
sim() {  # sim ROLE_ARN ACTION RESOURCE -> decision
  aws iam simulate-principal-policy --policy-source-arn "$1" --action-names "$2" \
    --resource-arns "$3" --query "EvaluationResults[0].EvalDecision" --output text 2>/dev/null
}
allowed() {  # allowed LABEL ROLE_ARN ACTION RESOURCE
  if [ "$(sim "$2" "$3" "$4")" = "allowed" ]; then pass "$1 may $3"; else fail "$1 should be allowed $3"; fi
}
denied() {  # denied LABEL ROLE_ARN ACTION RESOURCE
  if [ "$(sim "$2" "$3" "$4")" = "allowed" ]; then fail "$1 must NOT be allowed $3"; else pass "$1 cannot $3"; fi
}

section "API role: allowed"
for a in GetItem PutItem UpdateItem DeleteItem Query; do allowed "API role (main table)" "$API_ROLE_ARN" "dynamodb:$a" "$MAIN_ARN"; done
for a in PutItem Query; do allowed "API role (audit table)" "$API_ROLE_ARN" "dynamodb:$a" "$AUDIT_ARN"; done
allowed "API role (own log group)" "$API_ROLE_ARN" "logs:PutLogEvents" "$LOGS:/saas/dev/fastapi:*"

section "API role: denied"
for a in Scan BatchGetItem BatchWriteItem DeleteTable UpdateTable; do denied "API role (main table)" "$API_ROLE_ARN" "dynamodb:$a" "$MAIN_ARN"; done
for a in UpdateItem DeleteItem Scan DeleteTable BatchWriteItem; do denied "API role (audit table)" "$API_ROLE_ARN" "dynamodb:$a" "$AUDIT_ARN"; done
for a in AdminGetUser AdminCreateUser AdminDeleteUser AdminSetUserPassword ListUsers; do denied "API role (user pool)" "$API_ROLE_ARN" "cognito-idp:$a" "$POOL_ARN"; done
denied "API role (other log group)" "$API_ROLE_ARN" "logs:PutLogEvents" "$LOGS:/saas/dev/other:*"
denied "API role" "$API_ROLE_ARN" "logs:CreateLogGroup" "$LOGS:/saas/dev/other:*"
for a in s3:GetObject kms:Decrypt secretsmanager:GetSecretValue sns:Publish iam:PassRole lambda:InvokeFunction; do
  denied "API role" "$API_ROLE_ARN" "$a" "*"
done

section "Members role: allowed"
for a in GetItem PutItem UpdateItem Query; do allowed "Members role (main table)" "$MEMBERS_ROLE_ARN" "dynamodb:$a" "$MAIN_ARN"; done
allowed "Members role (audit table)" "$MEMBERS_ROLE_ARN" "dynamodb:PutItem" "$AUDIT_ARN"
allowed "Members role (user pool)" "$MEMBERS_ROLE_ARN" "cognito-idp:AdminGetUser" "$POOL_ARN"
allowed "Members role (own log group)" "$MEMBERS_ROLE_ARN" "logs:PutLogEvents" "$LOGS:/saas/dev/members:*"

section "Members role: denied"
denied "Members role (main table)" "$MEMBERS_ROLE_ARN" "dynamodb:DeleteItem" "$MAIN_ARN"
denied "Members role (main table)" "$MEMBERS_ROLE_ARN" "dynamodb:Scan" "$MAIN_ARN"
for a in Query UpdateItem DeleteItem; do denied "Members role (audit table)" "$MEMBERS_ROLE_ARN" "dynamodb:$a" "$AUDIT_ARN"; done
for a in AdminCreateUser AdminDeleteUser AdminSetUserPassword ListUsers; do denied "Members role (user pool)" "$MEMBERS_ROLE_ARN" "cognito-idp:$a" "$POOL_ARN"; done
denied "Members role (API log group)" "$MEMBERS_ROLE_ARN" "logs:PutLogEvents" "$LOGS:/saas/dev/fastapi:*"
for a in s3:GetObject kms:Decrypt secretsmanager:GetSecretValue sns:Publish iam:PassRole; do
  denied "Members role" "$MEMBERS_ROLE_ARN" "$a" "*"
done

# --------------------------------------------------------------- encryption
section "Encryption at rest"
for t in "$MAIN_TABLE" "$AUDIT_TABLE"; do
  sse="$(aws dynamodb describe-table --region "$REGION" --table-name "$t" --query 'Table.SSEDescription.SSEType' --output text 2>/dev/null)"
  if [ "$sse" = "None" ] || [ -z "$sse" ]; then
    pass "$t: encrypted at rest with the AWS-owned key (default, no KMS cost)"
  else
    pass "$t: encrypted with KMS ($sse). Make sure docs/security/iam-baseline.md says so"
  fi
done
pitr="$(aws dynamodb describe-continuous-backups --region "$REGION" --table-name "$AUDIT_TABLE" \
  --query 'ContinuousBackupsDescription.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus' --output text 2>/dev/null)"
if [ "$pitr" = "ENABLED" ]; then pass "$AUDIT_TABLE: point-in-time recovery is on"
else fail "$AUDIT_TABLE: point-in-time recovery is $pitr"; fi

if [ -n "$SITE_BUCKET" ] && [ "$SITE_BUCKET" != "None" ]; then
  algo="$(aws s3api get-bucket-encryption --bucket "$SITE_BUCKET" \
    --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm' --output text 2>/dev/null)"
  if [ "$algo" = "AES256" ] || [ "$algo" = "aws:kms" ]; then pass "site bucket: default encryption $algo"
  else fail "site bucket: no default encryption"; fi
  blocked="$(aws s3api get-public-access-block --bucket "$SITE_BUCKET" \
    --query 'PublicAccessBlockConfiguration.[BlockPublicAcls,BlockPublicPolicy,IgnorePublicAcls,RestrictPublicBuckets]' \
    --output text 2>/dev/null | tr '\t' ' ')"
  if [ "$blocked" = "True True True True" ]; then pass "site bucket: all public access blocked"
  else fail "site bucket: public access block is '$blocked'"; fi
fi

for lg in /saas/dev/fastapi /saas/dev/members /saas/dev/api-access; do
  days="$(aws logs describe-log-groups --region "$REGION" --log-group-name-prefix "$lg" \
    --query "logGroups[?logGroupName=='$lg'].retentionInDays | [0]" --output text 2>/dev/null)"
  if [ "$days" = "None" ] || [ -z "$days" ]; then fail "$lg: no retention set (logs kept forever) or group missing"
  else pass "$lg: retention $days days, encrypted by CloudWatch Logs by default"; fi
done
info "Cognito, Lambda environment variables and X-Ray are encrypted at rest by the services"

# ------------------------------------------------------------------- secrets
section "Secrets"
for fn in $FUNCTIONS; do
  names="$(aws lambda get-function-configuration --region "$REGION" --function-name "$fn" \
    --query 'keys(Environment.Variables)' --output text 2>/dev/null)"
  if printf '%s' "$names" | grep -Eiq 'SECRET|PASSWORD|TOKEN|API_?KEY|PRIVATE'; then
    fail "$fn: an environment variable name looks like a secret ($names)"
  else pass "$fn: environment variables are configuration only ($names)"; fi
done
count="$(aws secretsmanager list-secrets --region "$REGION" --query 'length(SecretList)' --output text 2>/dev/null)"
if [ "$count" = "0" ]; then pass "Secrets Manager holds no secrets (none are needed)"
elif [ -z "$count" ]; then info "could not list secrets (no permission)"
else warn "Secrets Manager holds $count secret(s). Each one needs a reason and a single-role grant in the baseline"; fi

# --------------------------------------------------------------- root account
section "Account hygiene"
summary="$(aws iam get-account-summary --query 'SummaryMap.[AccountMFAEnabled,AccountAccessKeysPresent]' --output text 2>/dev/null)"
mfa="$(printf '%s' "$summary" | cut -f1)"; keys="$(printf '%s' "$summary" | cut -f2)"
if [ "$mfa" = "1" ]; then pass "root user has MFA"; else fail "root user has no MFA"; fi
if [ "$keys" = "0" ]; then pass "root user has no access keys"; else fail "root user has access keys: delete them"; fi
who="$(aws sts get-caller-identity --query Arn --output text)"
case "$who" in
  *:root) fail "you are running as the root user: use an IAM or Identity Center user" ;;
  *) pass "running as a non-root identity" ;;
esac

echo
echo "Result: $PASSED passed, $FAILED failed, $WARNED warnings"
[ "$FAILED" -eq 0 ]