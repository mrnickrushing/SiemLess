from azure.mgmt.monitor.models import EventData

from app.services.connectors.azure_activity import activity_log_to_event


def test_activity_log_fields_are_read_from_sdk_models():
    log = EventData.deserialize(
        {
            "operationName": {
                "value": "Microsoft.Compute/virtualMachines/delete",
                "localizedValue": "Delete Virtual Machine",
            },
            "caller": "ops@contoso.com",
            "httpRequest": {"clientIpAddress": "203.0.113.9"},
            "eventTimestamp": "2026-12-19T10:00:00Z",
            "level": "Warning",
        }
    )
    event = activity_log_to_event(log)
    assert event["message"] == "Delete Virtual Machine"
    assert event["user"] == "ops@contoso.com"
    assert event["source_ip"] == "203.0.113.9"
    assert event["severity"] == "medium"
    assert event["timestamp"].year == 2026


def test_activity_log_with_missing_fields_still_maps():
    event = activity_log_to_event(EventData.deserialize({}))
    assert event["message"] == "Azure activity"
    assert event["user"] is None and event["source_ip"] is None
    assert event["severity"] == "low"


async def test_poll_looks_back_stores_every_page_and_skips_seen(monkeypatch):
    import types
    from datetime import datetime, timedelta, timezone

    import azure.identity
    import azure.mgmt.monitor

    from app.services import event_store, redis_client as redis_module
    from app.services.connectors import azure_activity

    logs = [EventData.deserialize({"eventDataId": f"id-{i}"}) for i in range(150)]
    filters = []

    class Client:
        def __init__(self, *_):
            self.activity_logs = types.SimpleNamespace(
                list=lambda filter: filters.append(filter) or iter(logs)
            )

    class Redis:
        def __init__(self):
            self.keys = {}

        async def available(self):
            return True

        async def get(self, key):
            return self.keys.get(key)

        async def set(self, key, value, ex=None):
            self.keys[key] = value

    stored = []

    async def store(_db, event):
        stored.append(event)

    monkeypatch.setattr(azure.mgmt.monitor, "MonitorManagementClient", Client)
    monkeypatch.setattr(azure.identity, "ClientSecretCredential", lambda **_: None)
    monkeypatch.setattr(event_store, "store_event", store)
    monkeypatch.setattr(redis_module, "redis_client", Redis())

    connector = azure_activity.AzureActivityConnector({"subscription_id": "sub"})
    since = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
    assert await connector.poll(None, since) == 150
    assert (since - timedelta(minutes=30)).isoformat() in filters[0]
    assert await connector.poll(None, since) == 0  # all seen already
    assert len(stored) == 150

    # a storage failure fails the poll (checkpoint stays) and the retry skips stored ids
    logs.append(EventData.deserialize({"eventDataId": "new-1"}))
    logs.append(EventData.deserialize({"eventDataId": "new-2"}))

    async def failing(_db, event):
        if len(stored) == 151:
            raise RuntimeError("db down")
        stored.append(event)

    monkeypatch.setattr(event_store, "store_event", failing)
    try:
        await connector.poll(None, since)
        raise AssertionError("poll should have failed")
    except RuntimeError:
        pass
    monkeypatch.setattr(event_store, "store_event", store)
    assert await connector.poll(None, since) == 1
    assert len(stored) == 152

