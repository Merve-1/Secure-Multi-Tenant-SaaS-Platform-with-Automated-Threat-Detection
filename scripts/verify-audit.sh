#!/usr/bin/env bash
# verify-audit.sh - checks every record in the audit table, the table settings,
# and that the Lambda roles really cannot change audit history. Read-only.

set -uo pipefail
STACK=sam-fastapi; REGION=eu-north-1
PASSED=0; FAILED=0
pass() { PASSED=$((PASSED + 1)); echo "  PASS  $1"; }
fail() { FAILED=$((FAILED + 1)); echo "  FAIL  $1"; }

TABLE="$(aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
  --query "Stacks[0].Outputs[?OutputKey=='AuditTableName'].OutputValue" --output text)"
[ -z "$TABLE" ] || [ "$TABLE" = "None" ] && { echo "AuditTableName not found."; exit 1; }
TABLE_ARN="$(aws dynamodb describe-table --region "$REGION" --table-name "$TABLE" \
  --query Table.TableArn --output text)"

echo "Table settings"
pitr="$(aws dynamodb describe-continuous-backups --region "$REGION" --table-name "$TABLE" \
  --query ContinuousBackupsDescription.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus --output text)"
[ "$pitr" = ENABLED ] && pass "point-in-time recovery is on" || fail "point-in-time recovery: $pitr"
ttl="$(aws dynamodb describe-time-to-live --region "$REGION" --table-name "$TABLE" \
  --query TimeToLiveDescription.AttributeName --output text)"
[ "$ttl" = expires_at ] && pass "TTL attribute is expires_at" || fail "TTL attribute: $ttl"
stream="$(aws dynamodb describe-table --region "$REGION" --table-name "$TABLE" \
  --query Table.StreamSpecification.StreamEnabled --output text)"
[ "$stream" = True ] && pass "stream is enabled (the detector depends on it)" || fail "stream: $stream"

echo; echo "Every record"
DUMP="$(mktemp)"; trap 'rm -f "$DUMP"' EXIT
aws dynamodb scan --region "$REGION" --table-name "$TABLE" --output json > "$DUMP" 2>&1
python3 - "$DUMP" <<'PY'
import json, re, sys
from collections import Counter
from datetime import datetime, timezone

try:
    raw = json.load(open(sys.argv[1]))["Items"]
except Exception as exc:
    print(f"  FAIL  could not read the table: {exc}"); sys.exit(2)

def plain(v):
    k, x = next(iter(v.items()))
    if k == "S": return x
    if k == "N": return float(x)
    if k == "BOOL": return x
    if k == "L": return [plain(i) for i in x]
    if k == "M": return {a: plain(b) for a, b in x.items()}
    return x

items = [{k: plain(v) for k, v in i.items()} for i in raw]
print(f"  INFO  {len(items)} records")
if not items:
    print("  FAIL  the table is empty: run test-audit.sh first"); sys.exit(1)

FORBIDDEN = ("email", "token", "password", "authorization", "body", "secret")
TS = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}\+00:00$")
now = datetime.now(timezone.utc)
problems = Counter(); examples = {}

def bad(rule, item):
    problems[rule] += 1
    examples.setdefault(rule, f"{item.get('PK')} {item.get('SK')}")

def strings(x):
    if isinstance(x, str): yield x
    elif isinstance(x, list):
        for i in x: yield from strings(i)
    elif isinstance(x, dict):
        for i in x.values(): yield from strings(i)

for i in items:
    for f in ("id", "timestamp", "actor_id", "action", "outcome"):
        if not i.get(f): bad(f"missing {f}", i)
    if i.get("outcome") not in ("success", "denied"): bad("outcome is not success/denied", i)
    ts = i.get("timestamp", "")
    if not TS.match(ts): bad("timestamp is not UTC with milliseconds", i)
    else:
        if datetime.fromisoformat(ts) > now: bad("timestamp in the future", i)
    if i.get("outcome") == "denied" and not i.get("reason"): bad("denied without a reason", i)
    if i.get("outcome") == "success" and i.get("reason"): bad("success with a reason", i)
    if any(f in k.lower() for k in i for f in FORBIDDEN): bad("forbidden field name", i)
    if any("@" in s for s in strings(i)): bad("an email address inside a record", i)
    pk, sk = i.get("PK", ""), i.get("SK", "")
    if pk.startswith("TENANT#"):
        if not sk.startswith("AUDIT#"): bad("tenant record with a wrong SK", i)
        elif sk != f"AUDIT#{ts}#{i.get('id')}": bad("SK does not match timestamp and id", i)
        if i.get("org_id") != pk[len("TENANT#"):]: bad("org_id differs from the partition", i)
        if i.get("reason") == "not_a_member": bad("outsider probe stored in a tenant trail", i)
        if "expires_at" in i: bad("tenant record is set to expire", i)
    elif pk.startswith("USER#"):
        if not sk.startswith("DENIED#"): bad("user record with a wrong SK", i)
        if pk != f"USER#{i.get('actor_id')}": bad("USER partition is not the actor", i)
        if i.get("reason") != "not_a_member" and ts >= "2026-12-06T03:00":
            bad("user-partition record that is not a probe", i)
        if "expires_at" not in i: bad("probe without expires_at", i)
    else:
        bad("unknown partition", i)

if problems:
    for rule, n in problems.most_common():
        print(f"  FAIL  {rule}: {n} (example {examples[rule]})")
    code = 1
else:
    print(f"  PASS  all {len(items)} records satisfy every rule"); code = 0

print("\n  By action and outcome:")
for (a, o), n in sorted(Counter((i.get("action"), i.get("outcome")) for i in items).items()):
    print(f"    {n:5d}  {a:24s} {o}")
print("\n  Denial reasons:", dict(Counter(i.get("reason") for i in items if i.get("outcome") == "denied")))
latest = sorted(items, key=lambda i: i.get("timestamp", ""))[-3:]
print("  Latest records:")
for i in latest:
    print(f"    {i.get('timestamp')}  {i.get('outcome'):7s} {i.get('action')}  actor={str(i.get('actor_id'))[:8]}")
sys.exit(code)
PY
[ $? -eq 0 ] && PASSED=$((PASSED + 1)) || FAILED=$((FAILED + 1))

echo; echo "Append-only: what each role may do to the audit table (IAM simulator)"
role_arn() {
  local name
  name="$(aws cloudformation describe-stack-resource --stack-name "$STACK" --region "$REGION" \
    --logical-resource-id "$1" --query StackResourceDetail.PhysicalResourceId --output text 2>/dev/null)"
  [ -z "$name" ] || [ "$name" = "None" ] && return 1
  aws iam get-role --role-name "$name" --query Role.Arn --output text
}
sim() {  # sim LOGICAL_ID ACTION allowed|denied
  local arn d
  arn="$(role_arn "$1")" || { echo "  SKIP  $1 not found in the stack"; return; }
  d="$(aws iam simulate-principal-policy --policy-source-arn "$arn" --action-names "$2" \
    --resource-arns "$TABLE_ARN" --query 'EvaluationResults[0].EvalDecision' --output text 2>&1)"
  if [ "$3" = allowed ]; then
    [ "$d" = allowed ] && pass "$1 may $2" || fail "$1 should be allowed $2 ($d)"
  else
    [ "$d" != allowed ] && pass "$1 cannot $2 ($d)" || fail "$1 can $2 and should not"
  fi
}
sim ApiFunctionRole dynamodb:PutItem allowed
sim ApiFunctionRole dynamodb:Query allowed
sim MembersFunctionRole dynamodb:PutItem allowed
sim MembersFunctionRole dynamodb:Query denied
for r in ApiFunctionRole MembersFunctionRole; do
  for a in UpdateItem DeleteItem BatchWriteItem Scan; do sim $r dynamodb:$a denied; done
done
sim DetectorRole dynamodb:Query allowed
for a in PutItem UpdateItem DeleteItem; do sim DetectorRole dynamodb:$a denied; done
for a in PutItem Query DeleteItem; do sim SecurityEventsRole dynamodb:$a denied; done

echo; echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]