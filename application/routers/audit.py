"""Read the application audit trail of an organization (admins only).

    GET /orgs/{org_id}/audit

There is deliberately no endpoint that creates, changes or deletes audit
records: they are written only by the application's own code paths, in the same
transaction as the change they describe (successes) or when an attempt is
refused (denied). The audit table is append-only for the Lambda role.

Filters: outcome, action, actor_id, since, until. Newest first. Filters are
applied after the read, so a page can hold fewer than `limit` items: follow
next_cursor until it is null.
"""
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Query
from pydantic import BaseModel

from core.audit import Outcome, audit_out, query_org_audit
from core.auth import Member, require
from core.log import log_event
from core.schemas import Cursor, Limit

router = APIRouter(tags=["audit"])


class AuditOut(BaseModel):
    id: str
    timestamp: str
    actor_id: str
    action: str
    outcome: Outcome
    target_type: str | None = None
    target_id: str | None = None
    reason: str | None = None       # why it was denied
    request_id: str | None = None   # matches the API access log and CloudWatch
    method: str | None = None
    path: str | None = None
    details: dict[str, Any] = {}    # role, changed fields, from/to state, ...


class AuditList(BaseModel):
    items: list[AuditOut]
    next_cursor: str | None = None


@router.get("/orgs/{org_id}/audit", response_model=AuditList)
def list_audit(
    m: Member,
    limit: Limit = 50,
    cursor: Cursor = None,
    outcome: Annotated[Outcome | None, Query()] = None,
    action: Annotated[str | None, Query(max_length=64, pattern=r"^[a-z_.]+$")] = None,
    actor_id: Annotated[str | None, Query(max_length=64, pattern=r"^[A-Za-z0-9-]+$")] = None,
    since: Annotated[datetime | None, Query(description="ISO 8601, e.g. 2026-11-28T09:00:00Z")] = None,
    until: Annotated[datetime | None, Query(description="ISO 8601")] = None,
):
    require(m, "audit.read")
    page = query_org_audit(m.org_id, limit, cursor,
                           outcome.value if outcome else None, action, actor_id, since, until)
    log_event("audit.read", m.org_id, m.caller.user_id, count=len(page["items"]))
    return {"items": [AuditOut(**audit_out(i)) for i in page["items"]],
            "next_cursor": page["next_cursor"]}