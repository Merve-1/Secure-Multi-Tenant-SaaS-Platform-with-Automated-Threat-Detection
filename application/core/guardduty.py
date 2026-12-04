"""Turn an EventBridge GuardDuty event (real, sample or synthetic) into a Finding
that core.incidents can store and send.

Origin is part of the rule name and the dedupe key, so a real finding, a sample
and a synthetic test can never suppress one another. Findings hold IDs and
GuardDuty's own title only: no emails, no tokens.
"""
from typing import Any

from core.db import now
from core.detection import Finding

SOURCE_GUARDDUTY = "aws.guardduty"
MAX_SUMMARY = 300


def severity_label(value: Any) -> str:
    """GuardDuty scores: 7.0-8.9 high, 4.0-6.9 medium, 1.0-3.9 low. An unreadable
    score is treated as medium, so an alert is never lost."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return "medium"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _origin(event: dict, service: dict) -> str:
    if event.get("source") != SOURCE_GUARDDUTY:
        return "synthetic"
    if str(_dict(service.get("additionalInfo")).get("sample")).lower() == "true":
        return "sample"
    return "guardduty"


def _clean(text: Any) -> str:
    return "".join(ch for ch in str(text) if ch.isprintable())[:MAX_SUMMARY]


def finding_from_event(event: dict) -> Finding | None:
    """None if the event is not a usable GuardDuty finding."""
    detail = _dict(event.get("detail"))
    finding_id, finding_type = detail.get("id"), detail.get("type")
    if not finding_id or not finding_type:
        return None
    finding_id, finding_type = str(finding_id)[:128], str(finding_type)[:100]

    service = _dict(detail.get("service"))
    resource = _dict(detail.get("resource"))
    origin = _origin(event, service)
    try:
        count = max(1, int(service.get("count") or 1))
    except (TypeError, ValueError):
        count = 1
    stamp = now()

    return Finding(
        rule=f"{origin}:{finding_type}",
        severity=severity_label(detail.get("severity")),
        actor_id=str(resource.get("resourceType") or "unknown")[:64],
        org_id=None,
        count=count,
        distinct_orgs=0,
        window_seconds=0,
        first_seen=str(service.get("eventFirstSeen") or detail.get("createdAt") or stamp),
        last_seen=str(service.get("eventLastSeen") or detail.get("updatedAt") or stamp),
        actions=[finding_type],
        request_ids=[finding_id],   # for these incidents: the GuardDuty finding ID
        dedupe_key=f"{origin}#{finding_id}",
        summary=_clean(detail.get("title") or finding_type),
    )