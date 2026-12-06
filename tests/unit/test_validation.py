"""Request-model validation. No AWS access needed."""
import pytest
from pydantic import ValidationError

from routers.orgs import MemberAdd, OrgCreate, RoleChange
from routers.projects import ProjectCreate, ProjectUpdate
from routers.tasks import TaskCreate, TaskUpdate


def bad(model, **kwargs):
    with pytest.raises(ValidationError):
        model(**kwargs)


# ---------------------------------------------------------------- organizations
def test_org_name_limits():
    assert OrgCreate(name="a" * 100).name == "a" * 100
    bad(OrgCreate, name="a" * 101)
    bad(OrgCreate, name="")
    bad(OrgCreate)


def test_org_name_is_stripped_so_blank_names_fail():
    bad(OrgCreate, name="   ")
    assert OrgCreate(name="  Acme  ").name == "Acme"


@pytest.mark.parametrize("value", [123, None, ["a"], {"a": 1}, True])
def test_org_name_must_be_a_string(value):
    bad(OrgCreate, name=value)


@pytest.mark.parametrize("extra", ["org_id", "tenant_id", "role", "created_by", "admin_count"])
def test_unknown_fields_are_rejected(extra):
    bad(OrgCreate, name="x", **{extra: "y"})
    bad(ProjectCreate, name="x", **{extra: "y"})
    bad(TaskCreate, title="x", **{extra: "y"})


# ---------------------------------------------------------------- members
def test_member_email_and_role():
    assert MemberAdd(email="a@b.co").role.value == "member"
    for email in ["nope", "a@b", "@b.co", "a b@c.de", "a@b c.de", ""]:
        bad(MemberAdd, email=email)
    for role in ["owner", "Admin", "", "viewer", None]:
        bad(MemberAdd, email="a@b.co", role=role)
    bad(MemberAdd, email="a" * 320 + "@b.co")
    bad(RoleChange, role="superuser")


# ---------------------------------------------------------------- projects
def test_project_limits():
    ProjectCreate(name="a" * 100, description="d" * 1000)
    bad(ProjectCreate, name="a" * 101)
    bad(ProjectCreate, name="x", description="d" * 1001)
    bad(ProjectCreate, name="x", status="archived")   # not settable at creation


def test_project_update_rules():
    bad(ProjectUpdate)                      # empty update
    bad(ProjectUpdate, name=None)           # required fields cannot be nulled
    bad(ProjectUpdate, status=None)
    bad(ProjectUpdate, status="bogus")
    assert ProjectUpdate(description=None).description is None   # may be cleared


# ---------------------------------------------------------------- tasks
def test_task_limits():
    TaskCreate(title="t" * 200, description="d" * 2000)
    bad(TaskCreate, title="t" * 201)
    bad(TaskCreate, title="")
    bad(TaskCreate, title="x", description="d" * 2001)
    bad(TaskCreate, title="x", status="approved")
    bad(TaskCreate, title="x", approval_state="approved")


@pytest.mark.parametrize("owner", ["notanemail", "a@b", "a b@c.de", "@x.com"])
def test_task_owner_must_look_like_an_email(owner):
    bad(TaskCreate, title="x", owner=owner)


@pytest.mark.parametrize("due", ["2026-13-45", "tomorrow", "12/01/2026", "2026-02-30", 5])
def test_task_due_date_must_be_a_real_date(due):
    bad(TaskCreate, title="x", due_date=due)


def test_task_update_rules():
    bad(TaskUpdate)
    bad(TaskUpdate, title=None)
    bad(TaskUpdate, status=None)
    bad(TaskUpdate, approval_state="approved")   # only the workflow endpoints may change it
    bad(TaskUpdate, created_by="someone")
    assert TaskUpdate(due_date=None).due_date is None


# ---------------------------------------------------------------- known gap
@pytest.mark.xfail(strict=False, reason="Known gap: control characters are accepted in text fields")
def test_control_characters_are_rejected_in_names():
    bad(OrgCreate, name="line1\nline2")
    bad(ProjectCreate, name="tab\there")
    bad(TaskCreate, title="bell\x07")