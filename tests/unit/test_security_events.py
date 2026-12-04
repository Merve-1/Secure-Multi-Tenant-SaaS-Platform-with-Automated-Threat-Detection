"""GuardDuty / synthetic event mapping tests. They need no AWS access."""
import pytest

import security_events
from core.guardduty import finding_from_event, severity_label

TYPE = "Backdoor:EC2/C&CActivity.B!DNS"


def event(severity=8.0, source="aws.guardduty", sample=False, fid="f1", ftype=TYPE):
    service = {"eventFirstSeen": "2026-12-02T10:00:00.000Z",
               "eventLastSeen": "2026-12-02T10:05:00.000Z", "count": 3}
    if sample:
        service["additionalInfo"] = {"sample": True}
    return {"source": source, "detail-type": "GuardDuty Finding",
            "detail": {"id": fid, "type": ftype, "severity": severity,
                       "title": "Instance queried a bad domain",
                       "resource": {"resourceType": "Instance"}, "service": service}}


@pytest.mark.parametrize("score,label", [
    (8.9, "high"), (7.0, "high"), (6.9, "medium"), (4.0, "medium"),
    (3.9, "low"), (1.0, "low"), ("bad", "medium"), (None, "medium")])
def test_severity_label(score, label):
    assert severity_label(score) == label


def test_a_real_finding_is_mapped():
    f = finding_from_event(event())
    assert f.rule == f"guardduty:{TYPE}" and f.severity == "high"
    assert f.actor_id == "Instance" and f.org_id is None and f.count == 3
    assert f.request_ids == ["f1"] and f.dedupe_key == "guardduty#f1"
    assert f.first_seen.startswith("2026-12-02T10:00")
    assert f.summary == "Instance queried a bad domain"


def test_samples_and_synthetic_events_are_labelled_and_never_share_a_dedupe_key():
    sample = finding_from_event(event(sample=True))
    synthetic = finding_from_event(event(source="saas.synthetic"))
    real = finding_from_event(event())
    assert sample.rule.startswith("sample:") and synthetic.rule.startswith("synthetic:")
    assert len({sample.dedupe_key, synthetic.dedupe_key, real.dedupe_key}) == 3


def test_the_finding_has_no_floats_which_dynamodb_would_reject():
    d = finding_from_event(event(severity=8.3)).to_dict()
    assert not [k for k, v in d.items() if isinstance(v, float)]


@pytest.mark.parametrize("bad", [{}, {"detail": None}, {"detail": {"id": "x"}},
                                 {"detail": {"type": "T"}}, {"detail": "text"}])
def test_unusable_events_return_none(bad):
    assert finding_from_event(bad) is None


def test_odd_values_are_tolerated():
    e = event()
    e["detail"]["service"]["count"] = "many"
    e["detail"]["title"] = "line one\nline two"
    f = finding_from_event(e)
    assert f.count == 1 and "\n" not in f.summary


def test_the_handler_passes_findings_on(monkeypatch):
    handled = []
    monkeypatch.setattr(security_events, "handle_finding",
                        lambda f: handled.append(f) or "created")
    assert security_events.handler(event(), None) == {"status": "created"}
    assert len(handled) == 1


def test_the_handler_ignores_garbage(monkeypatch):
    monkeypatch.setattr(security_events, "handle_finding",
                        lambda f: (_ for _ in ()).throw(AssertionError("must not run")))
    assert security_events.handler({"detail": {}}, None) == {"status": "ignored"}
    assert security_events.handler("not a dict", None) == {"status": "ignored"}


def test_the_handler_lets_errors_through_so_lambda_retries(monkeypatch):
    def boom(finding):
        raise RuntimeError("SNS is down")
    monkeypatch.setattr(security_events, "handle_finding", boom)
    with pytest.raises(RuntimeError):
        security_events.handler(event(), None)