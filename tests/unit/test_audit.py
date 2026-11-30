"""Audit trail tests. They need no AWS access."""
import time

import pytest
from fastapi import HTTPException

import core.audit as audit
import core.auth as auth
from core.audit import DENIED_TTL_DAYS, audit_out, record_denied, target_from_path, tx_audit
from core.auth import Caller, Membership, require, require_member, require_task_access
from core.context import set_request_context
from core.permissions import allows

REQUIRED_FIELDS = {"id", "timestamp", "org_id", "actor_id", "action", "outcome",
                   "target_type", "target_id", "request_id", "method", "path"}


# ------------------------------------------------------------ the path parser
@pytest.mark.parametrize("path,expected", [
    ("/orgs/o1", ("org", "o1")),
    ("/orgs/o1/projects", ("org", "o1")),
    ("/orgs/o1/projects/p1", ("project", "p1")),
    ("/orgs/o1/projects/p1/tasks", ("project", "p1")),
    ("/orgs/o1/projects/p1/tasks/t1", ("task", "t1")),
    ("/orgs/o1/projects/p1/tasks/t1/approve", ("task", "t1")),
    ("/orgs/o1/members/u1", ("member", "u1")),
    ("/orgs/o1/approvals", ("org", "o1")),
    ("/health", (None, None)),
    ("", (None, None)),
])
def test_target_from_path(path, expected):
    assert target_from_path(path) == expected


# ------------------------------------------------------------ success records
def test_a_success_record_has_every_required_field():
    set_request_context("req-1", "PATCH", "/orgs/org-1/projects/p1/tasks/t1")
    op = tx_audit("org-1", "user-1", "task.update", "t1", project_id="p1", changed=["status"])
    item = op["Put"]["Item"]
    assert REQUIRED_FIELDS <= set(item)
    assert item["outcome"] == "success"
    assert item["actor_id"] == "user-1" and item["org_id"] == "org-1"
    assert item["action"] == "task.update"
    assert (item["target_type"], item["target_id"]) == ("task", "t1")
    assert item["request_id"] == "req-1" and item["method"] == "PATCH"
    assert item["PK"] == "TENANT#org-1"
    assert item["SK"] == f"AUDIT#{item['timestamp']}#{item['id']}"
    assert op["Put"]["TableName"] == "audit-test"
    assert op["Put"]["ConditionExpression"] == "attribute_not_exists(PK)"


def test_approval_actions_target_the_task():
    item = tx_audit("org-1", "u1", "approval.approve", "t9")["Put"]["Item"]
    assert (item["target_type"], item["target_id"]) == ("task", "t9")


def test_records_hold_ids_only():
    item = tx_audit("org-1", "u1", "member.add", "u2", role="member")["Put"]["Item"]
    for forbidden in ("email", "token", "password", "authorization", "body", "secret"):
        assert not [k for k in item if forbidden in k.lower()], forbidden


def test_extra_fields_cannot_override_the_standard_ones():
    item = tx_audit("org-1", "u1", "task.update", "t1", actor_id="someone-else",
                    outcome="denied")["Put"]["Item"]
    assert item["actor_id"] == "u1" and item["outcome"] == "success"


# ------------------------------------------------------------ denied attempts
def test_a_denied_attempt_by_a_member_is_stored_in_the_org(audit_writes):
    set_request_context("req-2", "DELETE", "/orgs/org-1/projects/p1")
    record_denied("project.delete", "user-1", "insufficient_role", org_id="org-1", role="member")
    item = audit_writes.puts[0]
    assert item["PK"] == "TENANT#org-1" and item["SK"].startswith("AUDIT#")
    assert item["outcome"] == "denied" and item["reason"] == "insufficient_role"
    assert item["action"] == "project.delete" and item["actor_id"] == "user-1"
    assert (item["target_type"], item["target_id"]) == ("project", "p1")
    assert item["role"] == "member" and item["request_id"] == "req-2"
    assert "expires_at" not in item  # audit history is kept


def test_an_outsider_probe_is_stored_under_the_caller_not_the_probed_org(audit_writes):
    set_request_context("req-3", "GET", "/orgs/org-victim/projects")
    record_denied("org.access", "user-evil", "not_a_member", requested_org="org-victim")
    item = audit_writes.puts[0]
    assert item["PK"] == "USER#user-evil" and item["SK"].startswith("DENIED#")
    assert item["requested_org"] == "org-victim" and item["outcome"] == "denied"
    assert item["target_id"] == "org-victim"
    assert item["expires_at"] > time.time() + (DENIED_TTL_DAYS - 1) * 86400
    assert not any(str(i["PK"]).startswith("TENANT#") for i in audit_writes.puts)


def test_a_failed_audit_write_never_changes_the_response(monkeypatch):
    class Broken:
        def put_item(self, **kwargs):
            raise RuntimeError("DynamoDB is down")

    monkeypatch.setattr(audit, "audit_table", lambda: Broken())
    record_denied("project.write", "user-1", "insufficient_role", org_id="org-1")  # no raise


# --------------------------------------------- the helpers actually record them
def test_require_records_an_insufficient_role_denial(audit_writes):
    m = Membership("org-1", Caller("user-1", "a@x.com"), "reviewer")
    with pytest.raises(HTTPException) as exc:
        require(m, "project.write")
    assert exc.value.status_code == 403
    item = audit_writes.puts[0]
    assert (item["action"], item["reason"], item["actor_id"]) == (
        "project.write", "insufficient_role", "user-1")


def test_task_ownership_denial_is_recorded_as_not_owner(audit_writes):
    m = Membership("org-1", Caller("user-1", "a@x.com"), "member")
    task = {"id": "t1", "created_by": "user-9", "owner": "other@x.com"}
    with pytest.raises(HTTPException):
        require_task_access(m, task, "delete")
    assert audit_writes.puts[0]["reason"] == "not_owner"
    assert audit_writes.puts[0]["action"] == "task.delete"


def test_a_reviewer_editing_a_task_is_recorded_as_insufficient_role(audit_writes):
    m = Membership("org-1", Caller("user-1", "a@x.com"), "reviewer")
    with pytest.raises(HTTPException):
        require_task_access(m, {"id": "t1", "created_by": "user-1"}, "write")
    assert audit_writes.puts[0]["reason"] == "insufficient_role"


def test_a_non_member_is_recorded_and_still_gets_404(audit_writes, monkeypatch):
    monkeypatch.setattr(auth, "get_item", lambda key: None)
    with pytest.raises(HTTPException) as exc:
        require_member("org-victim", Caller("user-evil", "e@x.com"))
    assert exc.value.status_code == 404
    item = audit_writes.puts[0]
    assert item["PK"] == "USER#user-evil" and item["reason"] == "not_a_member"


def test_allowed_actions_write_no_denial(audit_writes):
    require(Membership("org-1", Caller("u1", "a@x.com"), "admin"), "project.delete")
    assert audit_writes.puts == []


# ------------------------------------------------------------ reading records
def test_audit_out_separates_standard_fields_from_details():
    item = {"PK": "TENANT#o", "SK": "AUDIT#t#i", "entity_type": "audit", "id": "i",
            "timestamp": "2026-11-28T10:00:00.000+00:00", "org_id": "o", "actor_id": "u",
            "action": "task.update", "outcome": "success", "target_type": "task",
            "target_id": "t1", "changed": ["status"], "project_id": "p1"}
    out = audit_out(item)
    assert out["details"] == {"changed": ["status"], "project_id": "p1"}
    assert out["action"] == "task.update" and out["target_id"] == "t1"
    for internal in ("PK", "SK", "entity_type", "org_id"):
        assert internal not in out


def test_only_admins_read_the_audit_trail():
    assert allows("admin", "audit.read")
    assert not allows("member", "audit.read")
    assert not allows("reviewer", "audit.read")