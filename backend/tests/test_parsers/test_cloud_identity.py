"""CloudTrail, Okta, Entra ID and Kubernetes audit parsing."""
import json
from pathlib import Path

import pytest

from app.services.parsers import LogParser
from app.services.parsers.dispatcher import split_records

SAMPLES = Path(__file__).resolve().parents[2] / "detections" / "samples"
parser = LogParser()


def sample(name):
    return json.loads((SAMPLES / name).read_text())


def parse(name, **patch):
    rec = sample(name)
    rec.update(patch)
    return parser.normalize(parser.parse(json.dumps(rec)))


def test_cloudtrail_console_login():
    e = parse("aws/console_login.json")
    assert (e.log_type, e.category, e.action, e.user) == ("cloudtrail", "authentication", "success", "mary.major")
    assert e.source_ip == "198.51.100.24" and e.hostname == "aws:111122223333"
    assert e.parsed_fields["additionalEventData"]["MFAUsed"] == "Yes"
    assert e.timestamp.year == 2026


def test_cloudtrail_service_principal_is_not_an_ip():
    e = parse("aws/create_access_key.json", sourceIPAddress="iam.amazonaws.com")
    assert e.source_ip is None and e.parsed_fields["source_address"] == "iam.amazonaws.com"


def test_cloudtrail_assumed_role_user_and_error():
    e = parse("aws/stop_logging.json", errorCode="AccessDenied")
    assert e.user == "DevOpsRole/attacker-session" and e.action == "failed" and e.severity == "medium"


def test_cloudtrail_root_is_high():
    assert parse("aws/root_describe_instances.json").severity == "high"


def test_okta():
    e = parse("okta/session_start.json")
    assert (e.log_type, e.user, e.action, e.country) == ("okta", "jane.doe@example.com", "success", "United States")
    assert e.parsed_fields["geo_lat"] == pytest.approx(40.7128)


def test_entra_graph_and_monitor_shapes():
    g = parse("entra/signin_graph.json")
    assert (g.log_type, g.user, g.action, g.process) == ("entra_id", "adelev@contoso.example", "success", "Azure Portal")
    m = parser.normalize(parser.parse(json.dumps(sample("entra/signin_failed_monitor.json"))))
    assert (m.user, m.action, m.source_ip) == ("user0@contoso.example", "failed", "192.0.2.66")
    assert m.parsed_fields["ResultType"] == "50126" and m.parsed_fields["result_status"] == "Failure"


def test_k8s_audit():
    e = parse("k8s/pod_exec.json")
    assert (e.log_type, e.user, e.action, e.category) == ("k8s_audit", "dev-alice", "success", "kubernetes")
    assert "exec" in e.message and e.timestamp.microsecond == 123456


def test_split_records_containers():
    a, b = sample("aws/console_login.json"), sample("aws/stop_logging.json")
    assert len(split_records({"Records": [a, b]})) == 2
    assert len(split_records({"kind": "EventList", "items": [sample("k8s/pod_exec.json")] * 3})) == 3
    assert split_records({"detail-type": "AWS API Call via CloudTrail", "detail": a}) == [a]
    assert split_records({"CloudTrailEvent": json.dumps(a), "EventName": "ConsoleLogin"}) == [a]
    records = parser.parse_records(json.dumps({"Records": [a, b]}))
    assert [r["log_type"] for r in records] == ["cloudtrail", "cloudtrail"]


def test_generic_json_still_generic():
    p = parser.parse('{"message": "hello", "level": "error"}')
    assert p["log_type"] == "generic" and p["severity"] == "high"


def test_windows_event_id_extracted():
    p = parser.parse("<134>Jan 15 12:00:00 dc01 Security: Security Event ID 4625: Logon Failure "
                     "Logon Type: 3 Account Name: bob Source Network Address: 10.1.2.3")
    assert p["parsed_fields"]["EventID"] == 4625
