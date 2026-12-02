"""Incident deduplication and detector tests. They need no AWS access."""
from datetime import datetime, timezone

import pytest
from botocore.exceptions import ClientError

import core.incidents as inc
import detector
from core.detection import Finding

NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


def finding(severity="medium", key="repeated_authz_failures#o1#u1#7"):
    return Finding(rule="repeated_authz_failures", severity=severity, actor_id="u1",
                   org_id="o1", count=5, distinct_orgs=0, window_seconds=300,
                   first_seen="2026-12-01T11:58:00.000+00:00",
                   last_seen="2026-12-01T11:59:00.000+00:00",
                   actions=["project.write"], request_ids=["req-1", "req-2"],
                   dedupe_key=key, summary="u1 was denied 5 times in 300s in o1")


class FakeClient:
    def __init__(self, store):
        self.store = store

    def transact_write_items(self, TransactItems):
        keys = [(t["Put"]["Item"]["PK"], t["Put"]["Item"]["SK"]) for t in TransactItems]
        if any(k in self.store for k in keys):
            raise ClientError({"Error": {"Code": "TransactionCanceledException"},
                               "CancellationReasons": [{"Code": "ConditionalCheckFailed"},
                                                       {"Code": "None"}]}, "TransactWriteItems")
        for t in TransactItems:
            item = t["Put"]["Item"]
            self.store[(item["PK"], item["SK"])] = dict(item)


class FakeTable:
    def __init__(self):
        self.store = {}
        self.meta = type("M", (), {"client": FakeClient(self.store)})()

    def get_item(self, Key, **kwargs):
        item = self.store.get((Key["PK"], Key["SK"]))
        return {"Item": item} if item else {}

    def update_item(self, Key, **kwargs):
        self.store[(Key["PK"], Key["SK"])]["notified"] = True


class FakeSns:
    def __init__(self):
        self.sent = []
        self.fail = False

    def publish(self, **kwargs):
        if self.fail:
            raise RuntimeError("SNS is down")
        self.sent.append(kwargs)


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("INCIDENT_TABLE_NAME", "incidents-test")
    monkeypatch.setenv("INCIDENT_TOPIC_ARN", "arn:aws:sns:eu-north-1:123456789012:topic")
    table, sns = FakeTable(), FakeSns()
    monkeypatch.setattr(inc, "incident_table", lambda: table)
    monkeypatch.setattr(inc, "sns_client", lambda: sns)
    return table, sns


def incidents(table):
    return [v for (pk, _), v in table.store.items() if pk == "INCIDENT"]


def test_a_new_finding_creates_an_incident_and_sends_one_email(env):
    table, sns = env
    assert inc.handle_finding(finding()) == "created"
    assert len(incidents(table)) == 1 and len(sns.sent) == 1
    marker = next(v for (pk, _), v in table.store.items() if pk.startswith("DEDUPE#"))
    assert marker["notified"] is True and "expires_at" in marker


def test_the_same_burst_is_deduplicated(env):
    table, sns = env
    inc.handle_finding(finding())
    assert inc.handle_finding(finding()) == "duplicate"
    assert inc.handle_finding(finding()) == "duplicate"
    assert len(incidents(table)) == 1 and len(sns.sent) == 1


def test_an_escalation_to_high_creates_a_new_incident(env):
    table, sns = env
    inc.handle_finding(finding("medium"))
    assert inc.handle_finding(finding("high")) == "created"
    assert len(incidents(table)) == 2 and len(sns.sent) == 2


def test_a_different_window_is_a_different_incident(env):
    table, sns = env
    inc.handle_finding(finding(key="repeated_authz_failures#o1#u1#7"))
    inc.handle_finding(finding(key="repeated_authz_failures#o1#u1#8"))
    assert len(incidents(table)) == 2


def test_a_failed_email_is_retried_without_a_second_incident(env):
    table, sns = env
    sns.fail = True
    with pytest.raises(RuntimeError):
        inc.handle_finding(finding())
    assert len(incidents(table)) == 1 and sns.sent == []
    sns.fail = False
    assert inc.handle_finding(finding()) == "renotified"
    assert len(incidents(table)) == 1 and len(sns.sent) == 1
    assert inc.handle_finding(finding()) == "duplicate"
    assert len(sns.sent) == 1


def test_the_email_holds_ids_only(env):
    subject, body = inc.message_for(finding(), "inc-1")
    assert "@" not in subject + body
    assert subject.startswith("[MEDIUM]") and "u1" in body and "o1" in body


# ---------------------------------------------------------------- detector
def stream_record(name="INSERT", seq="1", outcome="denied"):
    return {"eventName": name, "dynamodb": {"SequenceNumber": seq, "NewImage": {
        "outcome": {"S": outcome}, "actor_id": {"S": "u1"}, "org_id": {"S": "o1"}}}}


def test_the_handler_skips_other_events(monkeypatch):
    monkeypatch.setattr(detector, "evaluate_record",
                        lambda item: (_ for _ in ()).throw(AssertionError("must not run")))
    assert detector.handler({"Records": [stream_record("REMOVE"),
                                         stream_record("MODIFY")]}, None) == {
        "batchItemFailures": []}


def test_the_handler_deserializes_and_handles_findings(monkeypatch):
    seen, handled = [], []
    monkeypatch.setattr(detector, "evaluate_record",
                        lambda item: seen.append(item) or [finding()])
    monkeypatch.setattr(detector, "handle_finding", lambda f: handled.append(f))
    result = detector.handler({"Records": [stream_record()]}, None)
    assert result == {"batchItemFailures": []}
    assert seen[0]["actor_id"] == "u1" and len(handled) == 1


def test_one_failing_record_is_reported_and_the_others_still_run(monkeypatch):
    def evaluate(item):
        if item["actor_id"] == "boom":
            raise RuntimeError("bad")
        return []
    monkeypatch.setattr(detector, "evaluate_record", evaluate)
    bad = stream_record(seq="2")
    bad["dynamodb"]["NewImage"]["actor_id"] = {"S": "boom"}
    result = detector.handler({"Records": [stream_record(seq="1"), bad,
                                           stream_record(seq="3")]}, None)
    assert result == {"batchItemFailures": [{"itemIdentifier": "2"}]}