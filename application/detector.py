"""Lambda entry point: reads new audit records from the DynamoDB stream and
runs the detection rules. Failures are reported per record, so one bad record
does not make the whole batch repeat."""
from boto3.dynamodb.types import TypeDeserializer

from core.detection import evaluate_record
from core.incidents import handle_finding
from core.log import logger

_deserializer = TypeDeserializer()


def to_item(new_image: dict) -> dict:
    return {key: _deserializer.deserialize(value) for key, value in new_image.items()}


def handler(event, context):
    failures = []
    for record in event.get("Records", []):
        if record.get("eventName") != "INSERT":
            continue
        try:
            item = to_item(record["dynamodb"]["NewImage"])
            for finding in evaluate_record(item):
                handle_finding(finding)
        except Exception as exc:  # noqa: BLE001 - reported, then retried by Lambda
            logger.error("detector_failed", extra={"action": "detect", "outcome": "error",
                                                   "error_type": type(exc).__name__})
            failures.append({"itemIdentifier": record["dynamodb"]["SequenceNumber"]})
    return {"batchItemFailures": failures}