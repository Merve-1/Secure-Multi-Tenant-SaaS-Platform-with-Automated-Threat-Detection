"""Lambda entry point for EventBridge security events (GuardDuty findings and
synthetic test events). An error is raised if the email cannot be sent, so
Lambda retries the event and core.incidents sends the missing alert."""
from core.guardduty import finding_from_event
from core.incidents import handle_finding
from core.log import logger


def handler(event, context):
    finding = finding_from_event(event if isinstance(event, dict) else {})
    if finding is None:
        logger.warning("security_event_ignored",
                       extra={"action": "detect", "outcome": "error"})
        return {"status": "ignored"}
    return {"status": handle_finding(finding)}