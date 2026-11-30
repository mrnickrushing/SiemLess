from datetime import datetime, timedelta, timezone
from types import SimpleNamespace


def test_connector_health_distinguishes_never_polled_error_stale_and_healthy():
    from app.routers.connectors import _row_to_dict

    now = datetime.now(timezone.utc)

    def connector(**changes):
        values = {
            "id": "id", "name": "source", "connector_type": "aws_cloudtrail", "config": {},
            "enabled": True, "last_polled_at": None, "last_error": None,
            "poll_interval_seconds": 300, "events_ingested_total": 0, "created_at": now,
        }
        values.update(changes)
        return _row_to_dict(SimpleNamespace(**values))

    assert connector()["health_status"] == "never_polled"
    assert connector(last_error="credentials rejected")["health_status"] == "error"
    assert connector(last_polled_at=now - timedelta(minutes=30))["health_status"] == "stale"
    assert connector(last_polled_at=now - timedelta(minutes=2))["health_status"] == "healthy"
    assert connector(enabled=False)["health_status"] == "disabled"

