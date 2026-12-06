"""Security incidents of one organization (admins only): GET /orgs/{org_id}/incidents.
Read-only. Only incidents whose org_id is this organization are returned."""
from typing import Any

from boto3.dynamodb.conditions import Attr, Key
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from core.auth import Member, require
from core.incidents import INCIDENT_PK, incident_table
from core.schemas import Cursor, Limit

router = APIRouter(tags=["incidents"])
MAX_PAGES = 5


class IncidentOut(BaseModel):
    id: str
    created_at: str
    rule: str
    severity: str
    status: str = "open"
    summary: str
    actor_id: str
    count: int = 0
    window_seconds: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    actions: list[str] = []
    request_ids: list[str] = []


class IncidentList(BaseModel):
    items: list[IncidentOut]
    next_cursor: str | None = None


@router.get("/orgs/{org_id}/incidents", response_model=IncidentList)
def list_incidents(m: Member, limit: Limit = 50, cursor: Cursor = None):
    require(m, "audit.read")
    kwargs: dict[str, Any] = {
        "KeyConditionExpression": Key("PK").eq(INCIDENT_PK),
        "FilterExpression": Attr("org_id").eq(m.org_id),
        "ScanIndexForward": False,
        "Limit": 100,
    }
    if cursor:
        if not cursor.startswith("20"):
            raise HTTPException(status_code=422, detail="Invalid cursor")
        kwargs["ExclusiveStartKey"] = {"PK": INCIDENT_PK, "SK": cursor}
    items: list[dict] = []
    last = None
    for _ in range(MAX_PAGES):
        resp = incident_table().query(**kwargs)
        items.extend(resp["Items"])
        last = resp.get("LastEvaluatedKey")
        if not last or len(items) >= limit:
            break
        kwargs["ExclusiveStartKey"] = last
    page = items[:limit]
    more = len(items) > limit or last
    next_cursor = page[-1]["SK"] if page and more else None
    return {"items": [IncidentOut(**i) for i in page], "next_cursor": next_cursor}