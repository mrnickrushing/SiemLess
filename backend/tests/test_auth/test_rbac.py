"""RBAC must fail closed: unknown users and lookup errors never get admin."""
from types import SimpleNamespace

import pytest

from app.config import settings
from app.services.rbac import rbac_service


class FakeDB:
    def __init__(self, user=None, error=False):
        self.user, self.error = user, error

    async def execute(self, _query):
        if self.error:
            raise RuntimeError("db down")
        user = self.user
        return SimpleNamespace(scalars=lambda: SimpleNamespace(first=lambda: user))


@pytest.mark.parametrize("db,username,role,expected", [
    (FakeDB(), settings.ADMIN_USERNAME, "admin", True),
    (FakeDB(), "sso-user@example.com", "admin", False),
    (FakeDB(), "sso-user@example.com", "readonly", True),
    (FakeDB(SimpleNamespace(role="analyst")), "alice", "analyst", True),
    (FakeDB(SimpleNamespace(role="analyst")), "alice", "admin", False),
    (FakeDB(SimpleNamespace(role="admin")), "agent:bot", "readonly", False),
    (FakeDB(error=True), "alice", "readonly", False),
])
async def test_has_role(db, username, role, expected):
    assert await rbac_service.has_role(db, username, role) is expected
