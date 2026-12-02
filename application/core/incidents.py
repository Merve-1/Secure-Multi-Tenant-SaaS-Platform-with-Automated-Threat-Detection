"""Incident records, deduplication and notification.

An incident is stored together with a marker item in ONE transaction. The
marker's key is the finding's dedupe key plus its severity, and both Puts are
conditional (attribute_not_exists), so a second finding for the same burst is
refused and no second alert goes out. If the email fails after the incident was
stored, the marker still says notified=False and the retry sends it again.

Records hold IDs only: no emails, no tokens.
"""
import os
import time
import uuid
from functools import lru_cache
from typing import Any

import boto3
from botocore.exceptions import ClientError

from core.db import now
from core.detection import Finding
from core.log import logger

INCIDENT_PK = "INCIDENT"
MARKER_PREFIX = "DEDUPE#"
MARKER_TTL_SECONDS = 7 * 86400


@lru_cache
def incident_table():
    return boto3.resource("dynamodb").Table(os.environ["INCIDENT_TABLE_NAME"])


@lru_cache
def sns_client():
    return boto3.client("sns")


def incident_key(finding: Finding) -> str:
    """Severity is part of the key, so an escalation sends a new alert."""
    return f"{finding.dedupe_key}#{finding.severity}"


def marker_key(finding: Finding) -> dict:
    return {"PK": f"{MARKER_PREFIX}{incident_key(finding)}", "SK": "MARKER"}


def build_items(finding: Finding, incident_id: str, created_at: str) -> tuple[dict, dict]:
    incident = {k: v for k, v in finding.to_dict().items() if v is not None}
    incident.update({"PK": INCIDENT_PK, "SK": f"{created_at}#{incident_id}",
                     "entity_type": "incident", "id": incident_id,
                     "created_at": created_at, "status": "open"})
    marker = {**marker_key(finding), "entity_type": "incident_marker",
              "incident_id": incident_id, "incident_sk": incident["SK"],
              "notified": False,
              "expires_at": int(time.time()) + MARKER_TTL_SECONDS}
    return incident, marker


def claim(finding: Finding) -> dict | None:
    """Store the incident. Returns it if this call created it, or None if an
    incident for the same burst and severity already exists."""
    incident, marker = build_items(finding, uuid.uuid4().hex, now())
    condition = "attribute_not_exists(PK)"
    try:
        incident_table().meta.client.transact_write_items(TransactItems=[
            {"Put": {"TableName": os.environ["INCIDENT_TABLE_NAME"], "Item": marker,
                     "ConditionExpression": condition}},
            {"Put": {"TableName": os.environ["INCIDENT_TABLE_NAME"], "Item": incident,
                     "ConditionExpression": condition}},
        ])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TransactionCanceledException":
            reasons = exc.response.get("CancellationReasons", [])
            if any(r.get("Code") == "ConditionalCheckFailed" for r in reasons):
                return None
        raise
    return incident


def message_for(finding: Finding, incident_id: str) -> tuple[str, str]:
    subject = f"[{finding.severity.upper()}] {finding.rule}"[:100]
    lines = [
        finding.summary,
        "",
        f"incident:   {incident_id}",
        f"rule:       {finding.rule}",
        f"severity:   {finding.severity}",
        f"actor_id:   {finding.actor_id}",
        f"org_id:     {finding.org_id or '-'}",
        f"count:      {finding.count} in {finding.window_seconds}s",
        f"orgs:       {finding.distinct_orgs}",
        f"first seen: {finding.first_seen}",
        f"last seen:  {finding.last_seen}",
        f"actions:    {', '.join(finding.actions)}",
        f"requests:   {', '.join(finding.request_ids)}",
        "",
        "Look the request IDs up in the audit trail and in CloudWatch (/saas/dev/fastapi).",
    ]
    return subject, "\n".join(lines)


def notify(finding: Finding, incident_id: str) -> None:
    subject, body = message_for(finding, incident_id)
    sns_client().publish(TopicArn=os.environ["INCIDENT_TOPIC_ARN"],
                         Subject=subject, Message=body)


def mark_notified(finding: Finding) -> None:
    incident_table().update_item(
        Key=marker_key(finding),
        UpdateExpression="SET notified = :t",
        ConditionExpression="attribute_exists(PK)",
        ExpressionAttributeValues={":t": True})


def handle_finding(finding: Finding) -> str:
    """Returns "created", "renotified" or "duplicate". Raises if the email
    cannot be sent, so the stream record is retried."""
    incident = claim(finding)
    if incident is not None:
        notify(finding, incident["id"])
        mark_notified(finding)
        logger.info("incident_created", extra={"action": finding.rule, "outcome": "success",
                                               "user_id": finding.actor_id,
                                               "tenant_id": finding.org_id,
                                               "severity": finding.severity})
        return "created"

    existing = incident_table().get_item(Key=marker_key(finding), ConsistentRead=True).get("Item")
    if existing and not existing.get("notified"):
        notify(finding, existing["incident_id"])
        mark_notified(finding)
        return "renotified"
    return "duplicate"