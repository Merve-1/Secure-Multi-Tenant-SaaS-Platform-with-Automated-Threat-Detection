"""Policy-as-code: the least-privilege baseline, checked on template.yaml.

These tests read the template only (no AWS access). They fail if someone adds a
function without its own role, attaches a managed policy, widens an action or a
resource, introduces a new service, or gives anything update/delete rights on the
audit table. When a test fails because a permission is genuinely needed, add it on
purpose, explain it in docs/security/iam-baseline.md, and extend the allow lists
here in the same commit.

    pip install pyyaml pytest
    pytest tests/unit/test_iam_baseline.py
"""
import json
import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

TEMPLATE = Path(__file__).resolve().parents[2] / "template.yaml"
pytestmark = pytest.mark.skipif(not TEMPLATE.exists(), reason="template.yaml not found")

ALLOWED_SERVICES = {"cognito-idp", "dynamodb", "logs", "xray", "sns"}

STREAM_READ = {"dynamodb:DescribeStream", "dynamodb:GetRecords",
               "dynamodb:GetShardIterator", "dynamodb:ListStreams"}

ALLOWED_DYNAMODB = {"dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query",
                    "dynamodb:UpdateItem", "dynamodb:DeleteItem"} | STREAM_READ

AUDIT_ALLOWED = {"dynamodb:PutItem", "dynamodb:Query"} | STREAM_READ
LOG_ALLOWED = {"logs:CreateLogStream", "logs:PutLogEvents"}
SECRET_LIKE = re.compile(r"(SECRET|PASSWORD|TOKEN|API_?KEY|PRIVATE)", re.IGNORECASE)


class CfnLoader(yaml.SafeLoader):
    """SafeLoader that understands CloudFormation short tags (!Ref, !GetAtt, !Sub...)."""


def _intrinsic(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node)
    else:
        value = loader.construct_mapping(node)
    return {suffix if suffix == "Ref" else f"Fn::{suffix}": value}


CfnLoader.add_multi_constructor("!", _intrinsic)


@pytest.fixture(scope="module")
def resources():
    return yaml.load(TEMPLATE.read_text(), Loader=CfnLoader)["Resources"]


def of_type(resources, resource_type):
    return {name: r for name, r in resources.items() if r.get("Type") == resource_type}


def as_list(value):
    return value if isinstance(value, list) else [value]


def statements(role):
    found = []
    for policy in role["Properties"].get("Policies", []):
        found.extend(as_list(policy["PolicyDocument"]["Statement"]))
    return found


def actions_of(statement):
    return set(as_list(statement["Action"]))


def mentions(statement, logical_id):
    return logical_id in json.dumps(statement.get("Resource"))


def roles_and_statements(resources):
    for role_name, role in of_type(resources, "AWS::IAM::Role").items():
        for statement in statements(role):
            yield role_name, statement


def role_logical_id(function):
    ref = function["Properties"]["Role"]["Fn::GetAtt"]
    return ref.split(".")[0] if isinstance(ref, str) else ref[0]


# ------------------------------------------------------------ one role each
def test_every_function_has_its_own_explicit_role(resources):
    functions = of_type(resources, "AWS::Serverless::Function")
    roles = of_type(resources, "AWS::IAM::Role")
    assert functions, "no functions found"
    used = []
    for name, fn in functions.items():
        props = fn["Properties"]
        assert "Role" in props, f"{name} has no explicit Role"
        assert "Policies" not in props, f"{name} uses SAM Policies instead of its own role"
        assert role_logical_id(fn) in roles, f"{name} points at a role that is not defined here"
        used.append(role_logical_id(fn))
    assert len(set(used)) == len(used), "two functions share one role"


def test_lambda_roles_have_no_managed_policies_and_trust_only_lambda(resources):
    functions = of_type(resources, "AWS::Serverless::Function")
    roles = of_type(resources, "AWS::IAM::Role")

    lambda_role_ids = {
        role_logical_id(fn)
        for fn in functions.values()
    }

    for name in lambda_role_ids:
        role = roles[name]
        props = role["Properties"]

        assert "ManagedPolicyArns" not in props, (
            f"{name} attaches managed policies"
        )

        for statement in as_list(
            props["AssumeRolePolicyDocument"]["Statement"]
        ):
            assert statement["Principal"] == {
                "Service": "lambda.amazonaws.com"
            }, name
def test_config_role_trusts_only_aws_config(resources):
    roles = of_type(resources, "AWS::IAM::Role")

    role = roles["ConfigRole"]
    props = role["Properties"]

    statements = as_list(
        props["AssumeRolePolicyDocument"]["Statement"]
    )

    assert statements
    for statement in statements:
        assert statement["Principal"] == {
            "Service": "config.amazonaws.com"
        }

    assert (
        "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
        in props["ManagedPolicyArns"]
    )
# -------------------------------------------------------- actions and resources
def test_no_wildcard_actions(resources):
    for role, statement in roles_and_statements(resources):
        for action in actions_of(statement):
            assert "*" not in action, f"{role} allows {action}"


def test_wildcard_resource_is_only_used_for_xray(resources):
    for role, statement in roles_and_statements(resources):
        if "*" in as_list(statement.get("Resource", [])):
            assert all(a.startswith("xray:") for a in actions_of(statement)), \
                f"{role} uses Resource '*' for {sorted(actions_of(statement))}"


def test_only_reviewed_services_are_used(resources):
    for role, statement in roles_and_statements(resources):
        for action in actions_of(statement):
            service = action.split(":")[0]
            assert service in ALLOWED_SERVICES, \
                f"{role} uses {action}. Justify it in docs/security/iam-baseline.md first."


def test_dynamodb_actions_are_item_level_only(resources):
    for role, statement in roles_and_statements(resources):
        for action in actions_of(statement):
            if action.startswith("dynamodb:"):
                assert action in ALLOWED_DYNAMODB, \
                    f"{role} allows {action} (no Scan, batch or table administration)"


def test_log_permissions_are_scoped_to_one_log_group(resources):
    for role, statement in roles_and_statements(resources):
        log_actions = {a for a in actions_of(statement) if a.startswith("logs:")}
        if log_actions:
            assert log_actions <= LOG_ALLOWED, f"{role}: {sorted(log_actions)}"
            assert "*" not in as_list(statement["Resource"]), f"{role}: logs on every resource"
            assert "LogGroup" in json.dumps(statement["Resource"]), f"{role}: not a log group ARN"


# ------------------------------------------------------------- the audit table
def test_audit_table_is_append_only_for_every_role(resources):
    for role, statement in roles_and_statements(resources):
        if mentions(statement, "AuditTable"):
            granted = actions_of(statement)
            assert granted <= AUDIT_ALLOWED, \
                f"{role} may do {sorted(granted - AUDIT_ALLOWED)} on the audit table"


def test_audit_and_main_table_are_never_in_the_same_statement(resources):
    for role, statement in roles_and_statements(resources):
        assert not (mentions(statement, "AuditTable") and mentions(statement, "MainTable")), role


def test_audit_table_has_point_in_time_recovery(resources):
    audit = resources["AuditTable"]["Properties"]
    assert audit["PointInTimeRecoverySpecification"]["PointInTimeRecoveryEnabled"] is True


# --------------------------------------------------------------------- cognito
def test_exactly_one_role_may_use_cognito_and_only_to_look_up_a_user(resources):
    cognito_roles = {}
    for role, statement in roles_and_statements(resources):
        cognito = {a for a in actions_of(statement) if a.startswith("cognito-idp:")}
        if cognito:
            cognito_roles.setdefault(role, set()).update(cognito)
            assert mentions(statement, "UserPool"), f"{role}: Cognito on something else"
    assert len(cognito_roles) == 1, f"roles with Cognito access: {sorted(cognito_roles)}"
    assert set().union(*cognito_roles.values()) == {"cognito-idp:AdminGetUser"}


def test_the_cognito_role_can_delete_nothing_and_serves_only_add_member(resources):
    role_with_cognito = next(
        role for role, statement in roles_and_statements(resources)
        if any(a.startswith("cognito-idp:") for a in actions_of(statement)))
    for role, statement in roles_and_statements(resources):
        if role == role_with_cognito:
            assert "dynamodb:DeleteItem" not in actions_of(statement)
    functions = of_type(resources, "AWS::Serverless::Function")
    owner = next(fn for fn in functions.values() if role_logical_id(fn) == role_with_cognito)
    routes = {(e["Properties"]["Method"], e["Properties"]["Path"])
              for e in owner["Properties"]["Events"].values()}
    assert routes == {("POST", "/orgs/{org_id}/members")}, routes


# ---------------------------------------------------- secrets and data at rest
def test_no_secret_like_environment_variables(resources):
    for name, fn in of_type(resources, "AWS::Serverless::Function").items():
        variables = fn["Properties"].get("Environment", {}).get("Variables", {})
        for key in variables:
            assert not SECRET_LIKE.search(key), \
                f"{name}: {key} looks like a secret. Use Secrets Manager (see iam-baseline.md)."


def test_site_bucket_is_private_and_encrypted(resources):
    bucket = resources["SiteBucket"]["Properties"]
    block = bucket["PublicAccessBlockConfiguration"]
    assert all(block[k] is True for k in ("BlockPublicAcls", "BlockPublicPolicy",
                                          "IgnorePublicAcls", "RestrictPublicBuckets"))
    assert "BucketEncryption" in bucket


def test_tables_use_default_encryption_on_purpose(resources):
    # No SSESpecification means the AWS-owned key (encrypted at rest, no KMS cost).
    # If you adopt a customer-managed key, change this test and the baseline together.
    for name in ("MainTable", "AuditTable"):
        assert "SSESpecification" not in resources[name]["Properties"], name

def test_sns_publish_is_limited_to_the_incident_topic(resources):
    for role, statement in roles_and_statements(resources):
        if any(a.startswith("sns:") for a in actions_of(statement)):
            assert actions_of(statement) == {"sns:Publish"}, role
            assert mentions(statement, "IncidentTopic"), \
                f"{role} may publish to something other than the incident topic"

def test_only_the_detector_reads_the_audit_stream(resources):
    for role, statement in roles_and_statements(resources):
        if actions_of(statement) & STREAM_READ:
            assert role == "DetectorRole", f"{role} may read the audit stream"
            assert "StreamArn" in json.dumps(statement["Resource"])