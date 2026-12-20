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
