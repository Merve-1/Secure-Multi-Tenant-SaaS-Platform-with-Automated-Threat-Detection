"""Detection rules over the audit trail: repeated authorization failures and
cross-tenant attempts.

The rules are pure functions over audit records (dicts), so they can be tested
without AWS. The loaders at the bottom read only what a rule needs, with Query
(the Lambda role has no Scan). Findings hold IDs only: no emails, no tokens.

Thresholds come from environment variables (see Thresholds.from_env). A missing
or invalid value falls back to the default, so a typo can never disable the
detector or crash it.
"""
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

from boto3.dynamodb.conditions import Attr, Key

from core.audit import AUDIT_PREFIX, DENIED_PREFIX, audit_table, utc_iso
from core.db import tpk

AUTHZ_REASONS = frozenset({"insufficient_role", "not_owner", "self_review", "invalid_role"})
PROBE_REASON = "not_a_member"

RULE_AUTHZ = "repeated_authz_failures"
RULE_PROBE = "cross_tenant_probes"

MAX_PAGES = 10          # bounds the cost of one evaluation
MAX_REQUEST_IDS = 10    # evidence kept per finding
MAX_WINDOW_SECONDS = 86400


# --------------------------------------------------------------------------
# Thresholds
# --------------------------------------------------------------------------
def _env_int(env: Mapping[str, str], name: str, default: int, maximum: int | None = None) -> int:
    try:
        value = int(env.get(name, ""))
    except ValueError:
        return default
    if value < 1:
        return default
    return min(value, maximum) if maximum else value


@dataclass(frozen=True)
class Thresholds:
    authz_count: int = 5
    authz_window: int = 300
    probe_count: int = 5
    probe_window: int = 600
    probe_orgs: int = 3

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Thresholds":
        env = os.environ if env is None else env
        d = cls()
        return cls(
            authz_count=_env_int(env, "DETECT_AUTHZ_COUNT", d.authz_count),
            authz_window=_env_int(env, "DETECT_AUTHZ_WINDOW_SECONDS", d.authz_window,
                                  MAX_WINDOW_SECONDS),
            probe_count=_env_int(env, "DETECT_PROBE_COUNT", d.probe_count),
            probe_window=_env_int(env, "DETECT_PROBE_WINDOW_SECONDS", d.probe_window,
                                  MAX_WINDOW_SECONDS),
            probe_orgs=_env_int(env, "DETECT_PROBE_ORGS", d.probe_orgs),
        )


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str            # "medium" or "high"
    actor_id: str
    org_id: str | None       # None for cross-tenant probes (the actor is an outsider)
    count: int
    distinct_orgs: int       # organizations probed (probes only, else 0)
    window_seconds: int
    first_seen: str
    last_seen: str
    actions: list[str]
    request_ids: list[str]
    dedupe_key: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_ts(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _in_window(records: Iterable[dict], start: datetime) -> list[tuple[datetime, dict]]:
    rows = []
    for record in records:
        ts = parse_ts(record.get("timestamp"))
        if ts is not None and ts >= start:
            rows.append((ts, record))
    rows.sort(key=lambda row: row[0])
    return rows


def _dedupe_key(rule: str, org_id: str | None, actor_id: str, now: datetime, window: int) -> str:
    bucket = int(now.timestamp() // window)
    return f"{rule}#{org_id or '-'}#{actor_id}#{bucket}"


def _evidence(rows: list[tuple[datetime, dict]]) -> tuple[list[str], list[str]]:
    actions = sorted({r.get("action") for _, r in rows if r.get("action")})
    request_ids = [r["request_id"] for _, r in rows if r.get("request_id")][-MAX_REQUEST_IDS:]
    return actions, request_ids


# --------------------------------------------------------------------------
# Rule 1: repeated authorization failures by one actor in one organization
# --------------------------------------------------------------------------
def repeated_authz_failures(records: Iterable[dict], now: datetime, th: Thresholds) -> list[Finding]:
    start = now - timedelta(seconds=th.authz_window)
    candidates = [r for r in records
                  if r.get("outcome") == "denied" and r.get("reason") in AUTHZ_REASONS
                  and r.get("org_id") and r.get("actor_id")]
    groups: dict[tuple[str, str], list[dict]] = {}
    for record in candidates:
        groups.setdefault((record["org_id"], record["actor_id"]), []).append(record)

    findings = []
    for (org_id, actor_id), group in groups.items():
        rows = _in_window(group, start)
        if len(rows) < th.authz_count:
            continue
        severity = "high" if len(rows) >= 2 * th.authz_count else "medium"
        actions, request_ids = _evidence(rows)
        findings.append(Finding(
            rule=RULE_AUTHZ, severity=severity, actor_id=actor_id, org_id=org_id,
            count=len(rows), distinct_orgs=0, window_seconds=th.authz_window,
            first_seen=rows[0][1]["timestamp"], last_seen=rows[-1][1]["timestamp"],
            actions=actions, request_ids=request_ids,
            dedupe_key=_dedupe_key(RULE_AUTHZ, org_id, actor_id, now, th.authz_window),
            summary=(f"{actor_id} was denied {len(rows)} times in {th.authz_window}s "
                     f"in {org_id}")))
    return findings


# --------------------------------------------------------------------------
# Rule 2: cross-tenant attempts (a user reaching for organizations they are not in)
# --------------------------------------------------------------------------
def cross_tenant_probes(records: Iterable[dict], now: datetime, th: Thresholds) -> list[Finding]:
    start = now - timedelta(seconds=th.probe_window)
    groups: dict[str, list[dict]] = {}
    for record in records:
        if record.get("outcome") == "denied" and record.get("reason") == PROBE_REASON \
                and record.get("actor_id"):
            groups.setdefault(record["actor_id"], []).append(record)

    findings = []
    for actor_id, group in groups.items():
        rows = _in_window(group, start)
        if not rows:
            continue
        orgs = {r.get("requested_org") or r.get("target_id") for _, r in rows}
        orgs.discard(None)
        many_orgs = len(orgs) >= th.probe_orgs
        if len(rows) < th.probe_count and not many_orgs:
            continue
        severity = "high" if many_orgs or len(rows) >= 2 * th.probe_count else "medium"
        actions, request_ids = _evidence(rows)
        findings.append(Finding(
            rule=RULE_PROBE, severity=severity, actor_id=actor_id, org_id=None,
            count=len(rows), distinct_orgs=len(orgs), window_seconds=th.probe_window,
            first_seen=rows[0][1]["timestamp"], last_seen=rows[-1][1]["timestamp"],
            actions=actions, request_ids=request_ids,
            dedupe_key=_dedupe_key(RULE_PROBE, None, actor_id, now, th.probe_window),
            summary=(f"{actor_id} tried to reach {len(orgs)} organization(s) they do not "
                     f"belong to, {len(rows)} times in {th.probe_window}s")))
    return findings


# --------------------------------------------------------------------------
# Loading: only the records one evaluation needs (Query, never Scan)
# --------------------------------------------------------------------------
def _query_pages(kwargs: dict) -> list[dict]:
    items: list[dict] = []
    for _ in range(MAX_PAGES):
        resp = audit_table().query(**kwargs)
        items.extend(resp["Items"])
        last = resp.get("LastEvaluatedKey")
        if not last:
            break
        kwargs["ExclusiveStartKey"] = last
    return items


def load_actor_probes(actor_id: str, now: datetime, th: Thresholds) -> list[dict]:
    """Outsider probes live under the caller's own partition."""
    start = now - timedelta(seconds=th.probe_window)
    return _query_pages({
        "KeyConditionExpression": Key("PK").eq(f"USER#{actor_id}")
        & Key("SK").between(f"{DENIED_PREFIX}{utc_iso(start)}", f"{DENIED_PREFIX}~"),
        "ScanIndexForward": False,
        "ConsistentRead": True,
    })


def load_org_denials(org_id: str, actor_id: str, now: datetime, th: Thresholds) -> list[dict]:
    """Denied records of one actor in one organization, newest first. The filter
    runs after the read, so a very busy organization may need several pages.
    MAX_PAGES bounds the cost."""
    start = now - timedelta(seconds=th.authz_window)
    return _query_pages({
        "KeyConditionExpression": Key("PK").eq(tpk(org_id))
        & Key("SK").between(f"{AUDIT_PREFIX}{utc_iso(start)}", f"{AUDIT_PREFIX}~"),
        "FilterExpression": Attr("outcome").eq("denied") & Attr("actor_id").eq(actor_id),
        "ScanIndexForward": False,
        "ConsistentRead": True,
    })


# --------------------------------------------------------------------------
# Entry point: called once per new audit record
# --------------------------------------------------------------------------
def evaluate_record(item: dict, now: datetime | None = None,
                    th: Thresholds | None = None) -> list[Finding]:
    """Decide which rule a new audit record can affect, load that actor's recent
    records, and run the rule. Successes and unrelated denials return []."""
    if item.get("outcome") != "denied" or not item.get("actor_id"):
        return []
    now = now or datetime.now(timezone.utc)
    th = th or Thresholds.from_env()
    actor_id, reason = item["actor_id"], item.get("reason")

    if reason == PROBE_REASON:
        return cross_tenant_probes(load_actor_probes(actor_id, now, th), now, th)
    if reason in AUTHZ_REASONS and item.get("org_id"):
        return repeated_authz_failures(
            load_org_denials(item["org_id"], actor_id, now, th), now, th)
    return []