import json

from app.routers.ingest import _unwrap_shipper_envelope

SSH = "Jan 15 10:00:00 web01 sshd[123]: Failed password for root from 203.0.113.9 port 22 ssh2"


def test_vector_envelope_is_unwrapped_with_host():
    line = json.dumps({"message": SSH, "host": "web01", "timestamp": "2026-01-15T10:00:00Z",
                       "source_type": "file", "file": "/var/log/auth.log"})
    assert _unwrap_shipper_envelope(line) == (SSH, "web01")


def test_fluent_bit_and_filebeat_envelopes():
    assert _unwrap_shipper_envelope(json.dumps({"log": SSH + "\n", "date": 1.7e9}))[0] == SSH
    raw, host = _unwrap_shipper_envelope(json.dumps(
        {"message": SSH, "@timestamp": "x", "host": {"name": "db01"}, "agent": {}, "ecs": {}}))
    assert (raw, host) == (SSH, "db01")


def test_real_json_records_are_left_alone():
    cloudtrail = json.dumps({"eventVersion": "1.08", "eventName": "ConsoleLogin", "message": "x"})
    app_log = json.dumps({"message": "user login", "user_id": 42, "level": "info"})
    for line in (cloudtrail, app_log, SSH, "{not json", json.dumps({"message": {"nested": 1}})):
        assert _unwrap_shipper_envelope(line) == (line, None)
