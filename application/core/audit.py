"""Application audit trail.

Every record answers: who (actor_id), where (org_id), what (action), on what
(target_type + target_id), with what result (outcome: success or denied) and
when (timestamp), plus the request it belongs to (request_id, method, path).
Records hold IDs only: no emails, tokens, passwords or request bodies.

Storage: a DEDICATED table (AUDIT_TABLE_NAME). The Lambda role may only write to
it and query it. It has no UpdateItem or DeleteItem permission, so the
application cannot alter or remove audit history, even through a bug.

  Org event       PK=TENANT#<org>  SK=AUDIT#<timestamp>#<id>
                  Successes (written in the SAME transaction as the change they
                  describe) and denied attempts by members of that org
                  (insufficient role, not the owner, reviewing own work).
  Outsider probe  PK=USER#<user>   SK=DENIED#<timestamp>#<id>   (expires)
                  Attempts to reach an org the caller does not belong to. Stored
                  under the CALLER, never under the org they probed, so an
                  outsider cannot write into another tenant's audit trail. The
                  partition makes "repeated cross-tenant attempts by one user"
                  a single Query, which is what threat detection needs.
"""
import os
import time
import uuid
from datetime import datetime, timezone
from enum import Enum
from functools import lru_cache, reduce
from typing import Any

import boto3
from boto3.dynamodb.conditions import Attr, Key
from fastapi import HTTPException

from core.context import request_context
from core.db import now, tpk
from core.log import log_denied, logger

AUDIT_PREFIX = "AUDIT#"
DENIED_PREFIX = "DENIED#"
DENIED_TTL_DAYS = 30


class Outcome(str, Enum):
    success = "success"
    denied = "denied"


# What a successful action's target is, from the action's prefix.
TARGET_TYPES = {"org": "org", "member": "member", "project": "project",
                "task": "task", "approval": "task"}

# URL collections that identify a target.
_COLLECTIONS = {"members": "member", "projects": "project", "tasks": "task"}

STANDARD_FIELDS = {"id", "timestamp", "actor_id", "action", "outcome", "target_type",
                   "target_id", "reason", "request_id", "method", "path", "org_id"}
INTERNAL_FIELDS = {"PK", "SK", "entity_type", "expires_at", "created_at"}


@lru_cache
def audit_table():
    return boto3.resource("dynamodb").Table(os.environ["AUDIT_TABLE_NAME"])


def audit_table_name() -> str:
    return os.environ["AUDIT_TABLE_NAME"]


def target_from_path(path: str) -> tuple[str | None, str | None]:
    """Best-effort target (type, id) from a URL path such as
    /orgs/<org>/projects/<p>/tasks/<t>/approve  ->  ("task", "<t>")."""
    parts = [p for p in path.split("/") if p]
    if len(parts) < 2 or parts[0] != "orgs":
        return None, None
    target: tuple[str | None, str | None] = ("org", parts[1])
    rest, i = parts[2:], 0
    while i + 1 < len(rest) and rest[i] in _COLLECTIONS:
        target = (_COLLECTIONS[rest[i]], rest[i + 1])
        i += 2
    return target


def audit_record(org_id: str | None, actor_id: str, action: str, outcome: str,
                 target_type: str | None = None, target_id: str | None = None,
                 reason: str | None = None, /, **extra: Any) -> dict:
    """Build the record. The caller adds PK and SK."""
    ctx = request_context()
    standard = {
        "id": uuid.uuid4().hex,
        "entity_type": "audit",
        "timestamp": now(),
        "org_id": org_id,
        "actor_id": actor_id,
        "action": action,
        "outcome": outcome,
        "target_type": target_type,
        "target_id": target_id,
        "reason": reason,
        "request_id": ctx.get("request_id"),
        "method": ctx.get("method"),
        "path": ctx.get("path"),
    }
    record = {**extra, **standard}
    return {k: v for k, v in record.items() if v is not None}


def tx_audit(org_id: str, actor_id: str, action: str, target_id: str | None = None,
             /, **extra: Any) -> dict:
    """A SUCCESS record, as a transaction operation, so a change and its audit
    record are written together or not at all."""
    target_type = TARGET_TYPES.get(action.split(".")[0])
    item = audit_record(org_id, actor_id, action, Outcome.success.value,
                        target_type, target_id, **extra)
    item["PK"] = tpk(org_id)
    item["SK"] = f"{AUDIT_PREFIX}{item['timestamp']}#{item['id']}"
    return {"Put": {"TableName": audit_table_name(), "Item": item,
                    "ConditionExpression": "attribute_not_exists(PK)"}}


def record_denied(action: str, actor_id: str, reason: str, org_id: str | None = None,
                  **extra: Any) -> None:
    """Log AND persist a denied attempt.

    org_id is given only when the caller is a verified member of that org. For
    outsiders (org_id None) the record goes under the caller's own partition and
    expires. Never raises: a failure to write the record must not change the
    403/404 the caller receives.
    """
    log_denied(action, org_id, actor_id, reason=reason, **extra)
    try:
        ctx = request_context()
        target_type, target_id = target_from_path(ctx.get("path") or "")
        if org_id:
            item = audit_record(org_id, actor_id, action, Outcome.denied.value,
                                target_type, target_id, reason, **extra)
            item["PK"] = tpk(org_id)
            item["SK"] = f"{AUDIT_PREFIX}{item['timestamp']}#{item['id']}"
        else:
            item = audit_record(None, actor_id, action, Outcome.denied.value,
                                target_type, target_id, reason, **extra)
            item["PK"] = f"USER#{actor_id}"
            item["SK"] = f"{DENIED_PREFIX}{item['timestamp']}#{item['id']}"
            item["expires_at"] = int(time.time()) + DENIED_TTL_DAYS * 86400
        audit_table().put_item(Item=item, ConditionExpression="attribute_not_exists(PK)")
    except Exception:  # noqa: BLE001 - see docstring
        logger.error("audit_write_failed", extra={"action": action, "outcome": "error"})

def utc_iso(value: datetime) -> str:
    """Format like now(): UTC, milliseconds, so strings sort chronologically."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def query_org_audit(org_id: str, limit: int, cursor: str | None, outcome: str | None = None,
                    action: str | None = None, actor_id: str | None = None,
                    since: datetime | None = None, until: datetime | None = None) -> dict:
    """Newest first. Filters are applied after the read, so a page can hold
    fewer than `limit` items: keep following next_cursor until it is null."""
    low = f"{AUDIT_PREFIX}{utc_iso(since)}" if since else AUDIT_PREFIX
    high = f"{AUDIT_PREFIX}{utc_iso(until)}#~" if until else f"{AUDIT_PREFIX}~"
    kwargs: dict[str, Any] = {
        "KeyConditionExpression": Key("PK").eq(tpk(org_id)) & Key("SK").between(low, high),
        "Limit": limit,
        "ScanIndexForward": False,
        "ConsistentRead": True,
    }
    filters = [Attr(name).eq(value) for name, value in
               (("outcome", outcome), ("action", action), ("actor_id", actor_id)) if value]
    if filters:
        kwargs["FilterExpression"] = reduce(lambda a, b: a & b, filters)
    if cursor:
        if not cursor.startswith(AUDIT_PREFIX):
            raise HTTPException(status_code=422, detail="Invalid cursor")
        # Only the sort key comes from the client; the partition key is rebuilt here.
        kwargs["ExclusiveStartKey"] = {"PK": tpk(org_id), "SK": cursor}
    resp = audit_table().query(**kwargs)
    last = resp.get("LastEvaluatedKey")
    return {"items": resp["Items"], "next_cursor": last["SK"] if last else None}


def audit_out(item: dict) -> dict:
    """Standard fields at the top level, everything else under `details`."""
    out = {k: item.get(k) for k in STANDARD_FIELDS if k != "org_id"}
    out["timestamp"] = item.get("timestamp") or item.get("created_at")
    out["details"] = {k: v for k, v in item.items()
                      if k not in STANDARD_FIELDS and k not in INTERNAL_FIELDS}
    return out