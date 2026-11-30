"""Shared test setup: fake environment and a recorder for audit writes."""
import os

import pytest

os.environ.setdefault("TABLE_NAME", "main-test")
os.environ.setdefault("AUDIT_TABLE_NAME", "audit-test")
os.environ.setdefault("USER_POOL_ID", "pool-test")
os.environ.setdefault("AWS_DEFAULT_REGION", "eu-north-1")

import core.audit as audit  # noqa: E402  (after the environment is set)


class AuditRecorder:
    def __init__(self):
        self.puts: list[dict] = []

    def put_item(self, **kwargs):
        self.puts.append(kwargs["Item"])


@pytest.fixture
def audit_writes(monkeypatch):
    """Replace the audit table with a recorder. No AWS calls are made."""
    recorder = AuditRecorder()
    monkeypatch.setattr(audit, "audit_table", lambda: recorder)
    return recorder