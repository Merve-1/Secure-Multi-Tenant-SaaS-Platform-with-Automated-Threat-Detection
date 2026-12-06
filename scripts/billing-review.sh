
#!/usr/bin/env bash
# billing-review.sh
# Read-only AWS billing review.
# Reports historical costs, service breakdown, budgets and alarms.

set -uo pipefail

# Project lifetime: adjust if necessary.
START="${1:-2026-11-01}"
END="$(date -u -d tomorrow +%Y-%m-%d)"

ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"

echo "=========================================="
echo " AWS BILLING REVIEW"
echo " Account: $ACCOUNT"
echo " Period: $START to today"
echo "=========================================="

echo
echo "== 1. COST BY SERVICE =="

aws ce get-cost-and-usage \
  --region us-east-1 \
  --time-period "Start=$START,End=$END" \
  --granularity MONTHLY \
  --metrics UnblendedCost \
  --group-by Type=DIMENSION,Key=SERVICE \
  --output json 2>&1 | python3 -c '
import json, sys

try:
    data = json.load(sys.stdin)
except Exception as e:
    print("Cost Explorer error:", e)
    raise SystemExit(1)

total = 0.0

for period in data.get("ResultsByTime", []):
    print("\nMonth:", period["TimePeriod"]["Start"][:7])

    rows = []
    for group in period.get("Groups", []):
        amount = float(group["Metrics"]["UnblendedCost"]["Amount"])
        rows.append((amount, group["Keys"][0]))

    rows.sort(reverse=True)

    for amount, service in rows:
        print(f"  {amount:12.4f} USD  {service}")
        total += amount

print(f"\n  TOTAL: {total:.4f} USD")
'

echo
echo "== 2. PROJECT TAG COST (if historically available) =="

aws ce get-cost-and-usage \
  --region us-east-1 \
  --time-period "Start=$START,End=$END" \
  --granularity MONTHLY \
  --metrics UnblendedCost \
  --filter '{
    "Tags": {
      "Key": "Project",
      "Values": ["multi-tenant-saas"]
    }
  }' \
  --output table 2>&1

echo
echo "== 3. AWS BUDGETS =="

aws budgets describe-budgets \
  --account-id "$ACCOUNT" \
  --query 'Budgets[].{
    Name:BudgetName,
    Limit:BudgetLimit.Amount,
    Spent:CalculatedSpend.ActualSpend.Amount,
    Forecast:CalculatedSpend.ForecastedSpend.Amount
  }' \
  --output table 2>&1

echo
echo "== 4. CLOUDWATCH ALARMS =="

for REGION in eu-north-1 us-east-1; do
    echo "Region: $REGION"

    aws cloudwatch describe-alarms \
      --region "$REGION" \
      --alarm-name-prefix saas-dev- \
      --query 'length(MetricAlarms)' \
      --output text 2>&1
done

echo
echo "=========================================="
echo " BILLING REVIEW COMPLETED"
echo "=========================================="
