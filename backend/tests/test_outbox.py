import uuid

from app.models.outbox import OutboxMessage
from app.services.event_store import enqueue_triggered_alerts


class _Collector:
    def __init__(self):
        self.rows = []

    def add(self, row):
        self.rows.append(row)


def test_alert_side_effects_are_persisted_as_outbox_work():
    db = _Collector()
    alert_id = uuid.uuid4()

    enqueue_triggered_alerts(db, [type("Alert", (), {"id": alert_id})()])

    assert len(db.rows) == 2
    assert {row.kind for row in db.rows} == {"alert_notification", "alert_playbook"}
    assert all(isinstance(row, OutboxMessage) for row in db.rows)
    assert all(row.payload == {"alert_id": str(alert_id)} for row in db.rows)
