"""Pins the authorization rules. A change to who may do what, or to which
transitions exist, fails here. No AWS access needed."""
import pytest

from core.auth import Caller, Membership, can_modify_task
from core.permissions import PERMISSIONS, allows
from core.workflow import (TRANSITIONS, InvalidTransition, available_actions,
                           is_locked, may_perform, next_state)


def m(role, uid="u1"):
    return Membership("o1", Caller(uid, f"{uid}@x.com"), role)


# ------------------------------------------------------------ permission matrix
EXPECTED = {
    "admin": {"org.read", "org.update", "org.delete", "member.read", "member.manage",
              "project.read", "project.write", "project.delete", "task.read",
              "task.create", "task.write", "task.delete", "review", "approval.reopen",
              "audit.read"},
    "member": {"org.read", "member.read", "project.read", "project.write", "task.read",
               "task.create", "task.write_own", "task.delete_own"},
    "reviewer": {"org.read", "member.read", "project.read", "task.read", "review"},
}


@pytest.mark.parametrize("role", list(EXPECTED))
def test_each_role_has_exactly_the_expected_permissions(role):
    assert set(PERMISSIONS[role]) == EXPECTED[role]


@pytest.mark.parametrize("role", ["", "Admin", "ADMIN", "owner", "viewer", None])
def test_unknown_roles_are_denied_everything(role):
    for permission in set().union(*EXPECTED.values()):
        assert not allows(role, permission)


def test_unknown_permissions_are_denied_to_everyone():
    for role in EXPECTED:
        assert not allows(role, "org.nuke")
        assert not allows(role, "")


@pytest.mark.parametrize("permission", ["audit.read", "approval.reopen", "member.manage",
                                        "org.delete", "org.update", "project.delete"])
def test_admin_only_permissions(permission):
    assert allows("admin", permission)
    assert not allows("member", permission) and not allows("reviewer", permission)


def test_reviewers_never_write():
    for permission in PERMISSIONS["reviewer"]:
        assert not permission.endswith((".write", ".create", ".delete", ".manage"))


# ------------------------------------------------------------ task ownership
def test_admin_may_modify_any_task():
    task = {"created_by": "u9", "owner": "other@x.com"}
    assert can_modify_task(m("admin"), task, "write")
    assert can_modify_task(m("admin"), task, "delete")


def test_member_may_modify_only_own_tasks():
    mine = {"created_by": "u1", "owner": "other@x.com"}
    assigned = {"created_by": "u9", "owner": "u1@x.com"}
    theirs = {"created_by": "u9", "owner": "other@x.com"}
    for action in ("write", "delete"):
        assert can_modify_task(m("member"), mine, action)
        assert can_modify_task(m("member"), assigned, action)
        assert not can_modify_task(m("member"), theirs, action)


def test_reviewer_may_not_modify_even_own_tasks():
    task = {"created_by": "u1", "owner": "u1@x.com"}
    assert not can_modify_task(m("reviewer"), task, "write")
    assert not can_modify_task(m("reviewer"), task, "delete")


# ------------------------------------------------------------ transitions
STATES = ["draft", "submitted", "approved", "changes_requested"]
TARGET = {"submit": "submitted", "withdraw": "draft", "approve": "approved",
          "request_changes": "changes_requested", "reopen": "draft"}
VALID = {("submit", "draft"), ("submit", "changes_requested"), ("withdraw", "submitted"),
         ("approve", "submitted"), ("request_changes", "submitted"), ("reopen", "approved")}


@pytest.mark.parametrize("action", list(TRANSITIONS))
@pytest.mark.parametrize("state", STATES)
def test_every_action_in_every_state(action, state):
    if (action, state) in VALID:
        assert next_state(action, state) == TARGET[action]
    else:
        with pytest.raises(InvalidTransition):
            next_state(action, state)


def test_unknown_actions_and_states_are_invalid():
    with pytest.raises(InvalidTransition):
        next_state("delete_everything", "draft")
    with pytest.raises(InvalidTransition):
        next_state("approve", "nonsense")


def test_the_transition_set_is_exactly_the_documented_one():
    assert set(TRANSITIONS) == set(TARGET)


def test_submitted_and_approved_are_locked_the_others_are_not():
    assert is_locked("submitted") and is_locked("approved")
    assert not is_locked("draft") and not is_locked("changes_requested")


# ------------------------------------------------------------ who may act
def test_reviewers_cannot_submit_or_withdraw():
    task = {"created_by": "u1", "owner": "u1@x.com", "submitted_by": "u1"}
    assert not may_perform(m("reviewer"), task, "submit")
    assert not may_perform(m("reviewer"), task, "withdraw")


def test_members_submit_only_tasks_they_authored():
    assert may_perform(m("member"), {"created_by": "u1"}, "submit")
    assert may_perform(m("member"), {"created_by": "u9", "owner": "u1@x.com"}, "submit")
    assert not may_perform(m("member"), {"created_by": "u9", "owner": "z@x.com"}, "submit")


def test_members_withdraw_only_what_they_submitted():
    assert may_perform(m("member"), {"submitted_by": "u1"}, "withdraw")
    assert not may_perform(m("member"), {"submitted_by": "u9"}, "withdraw")
    assert may_perform(m("admin"), {"submitted_by": "u9"}, "withdraw")


@pytest.mark.parametrize("action", ["approve", "request_changes"])
def test_members_can_never_review(action):
    assert not may_perform(m("member"), {"submitted_by": "u9"}, action)


@pytest.mark.parametrize("role", ["admin", "reviewer"])
@pytest.mark.parametrize("action", ["approve", "request_changes"])
def test_nobody_reviews_their_own_submission(role, action):
    assert not may_perform(m(role), {"submitted_by": "u1"}, action)
    assert may_perform(m(role), {"submitted_by": "u9"}, action)


def test_only_admins_reopen():
    assert may_perform(m("admin"), {}, "reopen")
    assert not may_perform(m("member"), {}, "reopen")
    assert not may_perform(m("reviewer"), {}, "reopen")


def test_unknown_action_is_never_allowed():
    for role in PERMISSIONS:
        assert not may_perform(m(role), {}, "teleport")


def test_available_actions_follow_state_and_role():
    submitted_by_u1 = {"approval_state": "submitted", "submitted_by": "u1", "created_by": "u1"}
    assert available_actions(m("reviewer", "u2"), submitted_by_u1) == ["approve", "request_changes"]
    assert available_actions(m("admin", "u1"), submitted_by_u1) == ["withdraw"]
    assert available_actions(m("member", "u1"), {"created_by": "u1"}) == ["submit"]  # legacy = draft
    assert available_actions(m("admin"), {"approval_state": "approved"}) == ["reopen"]
    assert available_actions(m("member"), {"approval_state": "approved"}) == []
    assert available_actions(m("reviewer"), {"approval_state": "draft"}) == []