"""Detection rule tests. They need no AWS access."""
from datetime import datetime, timedelta, timezone

import core.detection as det
from core.detection import (Thresholds, cross_tenant_probes, evaluate_record,
                            repeated_authz_failures)

NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
TH = Thresholds(authz_count=3, authz_window=300, probe_count=3, probe_window=600, probe_orgs=2)


def ts(seconds_ago: int) -> str:
    return (NOW - timedelta(seconds=seconds_ago)).isoformat(timespec="milliseconds")


def denial(seconds_ago, actor="u1", org="o1", reason="insufficient_role",
           action="project.write", outcome="denied"):
    return {"timestamp": ts(seconds_ago), "actor_id": actor, "org_id": org, "reason": reason,
            "action": action, "outcome": outcome, "request_id": f"req-{actor}-{seconds_ago}"}


def probe(seconds_ago, actor="evil", org="org-x"):
    return {"timestamp": ts(seconds_ago), "actor_id": actor, "org_id": None,
            "reason": "not_a_member", "action": "org.access", "outcome": "denied",
            "requested_org": org, "request_id": f"req-{actor}-{seconds_ago}-{org}"}


# ---------------------------------------------------------- authz failures
def test_below_the_threshold_nothing_fires():
    assert repeated_authz_failures([denial(10), denial(20)], NOW, TH) == []


def test_at_the_threshold_one_finding_fires():
    found = repeated_authz_failures([denial(10), denial(20), denial(30)], NOW, TH)
    assert len(found) == 1
    f = found[0]
    assert (f.rule, f.severity, f.actor_id, f.org_id, f.count) == (
        "repeated_authz_failures", "medium", "u1", "o1", 3)
    assert f.first_seen < f.last_seen
    assert len(f.request_ids) == 3


def test_twice_the_threshold_is_high_severity():
    found = repeated_authz_failures([denial(i * 5) for i in range(1, 7)], NOW, TH)
    assert found[0].severity == "high"


def test_old_denials_outside_the_window_do_not_count():
    records = [denial(10), denial(20)] + [denial(1000 + i) for i in range(5)]
    assert repeated_authz_failures(records, NOW, TH) == []


def test_only_authorization_reasons_and_denials_count():
    records = [denial(10, reason="locked"), denial(20, reason="locked"),
               denial(30, reason="locked"), denial(40, outcome="success"),
               denial(50, outcome="success")]
    assert repeated_authz_failures(records, NOW, TH) == []


def test_actors_are_counted_separately():
    records = [denial(10, actor="u1"), denial(20, actor="u1"),
               denial(30, actor="u2"), denial(40, actor="u2")]
    assert repeated_authz_failures(records, NOW, TH) == []


def test_organizations_are_counted_separately():
    records = [denial(10, org="o1"), denial(20, org="o1"),
               denial(30, org="o2"), denial(40, org="o2")]
    assert repeated_authz_failures(records, NOW, TH) == []


def test_two_actors_over_the_threshold_give_two_findings():
    records = [denial(i * 5, actor=a) for a in ("u1", "u2") for i in range(1, 4)]
    assert {f.actor_id for f in repeated_authz_failures(records, NOW, TH)} == {"u1", "u2"}


# ---------------------------------------------------------- cross-tenant probes
def test_probes_below_both_limits_do_not_fire():
    assert cross_tenant_probes([probe(10), probe(20)], NOW, TH) == []


def test_repeated_probes_of_one_org_fire_as_medium():
    found = cross_tenant_probes([probe(10), probe(20), probe(30)], NOW, TH)
    assert len(found) == 1
    assert (found[0].severity, found[0].distinct_orgs, found[0].count) == ("medium", 1, 3)
    assert found[0].org_id is None


def test_probing_several_orgs_fires_early_as_high():
    found = cross_tenant_probes([probe(10, org="a"), probe(20, org="b")], NOW, TH)
    assert len(found) == 1
    assert (found[0].severity, found[0].distinct_orgs) == ("high", 2)


def test_old_probes_do_not_count():
    assert cross_tenant_probes([probe(5000, org="a"), probe(5001, org="b"),
                                probe(5002, org="c")], NOW, TH) == []


def test_probes_are_counted_per_user():
    records = [probe(10, actor="a", org="x"), probe(20, actor="b", org="y")]
    assert cross_tenant_probes(records, NOW, TH) == []


# ---------------------------------------------------------- dedupe and privacy
def test_dedupe_key_is_stable_inside_a_window_and_changes_after_it():
    records = [denial(10), denial(20), denial(30)]
    a = repeated_authz_failures(records, NOW, TH)[0].dedupe_key
    b = repeated_authz_failures(records, NOW + timedelta(seconds=1), TH)[0].dedupe_key
    later = NOW + timedelta(seconds=301)
    c = repeated_authz_failures([denial(10)] * 0 + [
        {**denial(0), "timestamp": (later - timedelta(seconds=s)).isoformat()} for s in (1, 2, 3)
    ], later, TH)[0].dedupe_key
    assert a == b and a != c


def test_findings_hold_ids_only():
    f = repeated_authz_failures([denial(10), denial(20), denial(30)], NOW, TH)[0].to_dict()
    for forbidden in ("email", "token", "password", "body"):
        assert not [k for k in f if forbidden in k]
        assert forbidden not in str(f.values()).lower()


# ---------------------------------------------------------- thresholds
def test_thresholds_default_when_unset():
    assert Thresholds.from_env({}) == Thresholds()


def test_thresholds_can_be_overridden():
    th = Thresholds.from_env({"DETECT_AUTHZ_COUNT": "2", "DETECT_PROBE_ORGS": "4",
                              "DETECT_AUTHZ_WINDOW_SECONDS": "60"})
    assert (th.authz_count, th.probe_orgs, th.authz_window) == (2, 4, 60)


def test_invalid_thresholds_fall_back_to_defaults():
    th = Thresholds.from_env({"DETECT_AUTHZ_COUNT": "abc", "DETECT_PROBE_COUNT": "0",
                              "DETECT_PROBE_ORGS": "-3"})
    assert th == Thresholds()


def test_windows_are_capped():
    th = Thresholds.from_env({"DETECT_AUTHZ_WINDOW_SECONDS": "999999999"})
    assert th.authz_window == det.MAX_WINDOW_SECONDS


# ---------------------------------------------------------- entry point
def test_evaluate_record_routes_probes_to_the_probe_rule(monkeypatch):
    calls = []
    monkeypatch.setattr(det, "load_actor_probes",
                        lambda actor, now, th: calls.append(actor) or [probe(1), probe(2), probe(3)])
    found = evaluate_record(probe(1), NOW, TH)
    assert calls == ["evil"]
    assert found[0].rule == "cross_tenant_probes"

def test_evaluate_record_routes_authz_denials_to_the_authz_rule(monkeypatch):
    calls = []
    monkeypatch.setattr(det, "load_org_denials",
                        lambda org, actor, now, th: calls.append((org, actor))
                        or [denial(1), denial(2), denial(3)])
    found = evaluate_record(denial(1), NOW, TH)
    assert calls == [("o1", "u1")] and found[0].rule == "repeated_authz_failures"


def test_evaluate_record_ignores_successes_and_unrelated_denials(monkeypatch):
    def boom(*args):
        raise AssertionError("must not load anything")
    monkeypatch.setattr(det, "load_actor_probes", boom)
    monkeypatch.setattr(det, "load_org_denials", boom)
    assert evaluate_record(denial(1, outcome="success"), NOW, TH) == []
    assert evaluate_record(denial(1, reason="locked"), NOW, TH) == []