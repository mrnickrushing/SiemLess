from types import SimpleNamespace
import uuid

import pytest

from app.models.rule_version import CorrelationRuleVersion
from app.routers.rules import _record_rule_version


class _VersionSession:
    def __init__(self):
        self.rows = []

    async def scalar(self, _query):
        return 2

    def add(self, row):
        self.rows.append(row)


@pytest.mark.asyncio
async def test_rule_change_records_next_immutable_snapshot_version():
    db = _VersionSession()
    rule = SimpleNamespace(
        id=uuid.uuid4(), name="SSH brute force", description="multiple failures",
        enabled=True, severity="high", category="authentication",
        condition={"field": "action", "op": "eq", "value": "failed"},
        threshold=5, time_window=60, mitre_tactic="credential-access",
        mitre_technique="T1110", mitre_techniques=["T1110"], rule_uid="ssh-brute",
        source="custom", source_document=None, alert_title_template="{rule_name}",
        alert_description_template="{count}", tags=["auth"],
    )

    await _record_rule_version(db, rule, "analyst", "tuned threshold")

    assert len(db.rows) == 1
    row = db.rows[0]
    assert isinstance(row, CorrelationRuleVersion)
    assert row.version == 3
    assert row.rule_id == rule.id
    assert row.actor == "analyst"
    assert row.change_reason == "tuned threshold"
    assert row.snapshot["threshold"] == 5
