#!/usr/bin/env bash
# billing-review.sh - month-to-date cost by service, budget status, alarm count.
# Read-only. Cost Explorer must be enabled in the console (data appears after
# about 24 hours), and each Cost Explorer API call is itself billed a small fee
# (confirm on the Cost Explorer pricing page).

set -uo pipefail
START="$(date -u +%Y-%m-01)"
END="$(date -u -d tomorrow +%Y-%m-%d)"

echo "Month to date ($START to today), by service"
aws ce get-cost-and-usage --region us-east-1 \
  --time-period "Start=$START,End=$END" --granularity MONTHLY \
  --metrics UnblendedCost --group-by Type=DIMENSION,Key=SERVICE \
  --output json 2>&1 | python3 -c '
import json, sys
raw = sys.stdin.read()
try:
    data = json.loads(raw)
except ValueError:
    print("  Cost Explorer is not available yet:", raw.strip()[:200]); raise SystemExit
rows = []
for period in data.get("ResultsByTime", []):
    for g in period.get("Groups", []):
        amount = float(g["Metrics"]["UnblendedCost"]["Amount"])
        rows.append((amount, g["Keys"][0]))
rows.sort(reverse=True)
for amount, name in rows:
    print(f"  {amount:10.4f} USD  {name}")
print(f"  {sum(a for a, _ in rows):10.4f} USD  TOTAL")
'

echo
echo "Budget"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
aws budgets describe-budgets --account-id "$ACCOUNT" \
  --query 'Budgets[].{name:BudgetName,limit:BudgetLimit.Amount,spent:CalculatedSpend.ActualSpend.Amount,forecast:CalculatedSpend.ForecastedSpend.Amount}' \
  --output table 2>&1

echo
echo "Alarms in this project (confirm the free allowance on the CloudWatch pricing page)"
aws cloudwatch describe-alarms --region eu-north-1 --alarm-name-prefix saas-dev- \
  --query 'length(MetricAlarms)' --output text