"""OCSF 1.3 rendering of stored events."""
from datetime import datetime, timezone

from app.services.ocsf import to_ocsf

TS = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)


def _ev(**kw):
    base = {"id": "6f1c1d5e-0000-4000-8000-000000000001", "timestamp": TS, "log_source": "test",
            "severity": "high", "parsed_fields": {}}
    return {**base, **kw}


def test_failed_ssh_login_is_authentication_logon_failure():
    o = to_ocsf(_ev(category="authentication", log_type="syslog", action="failed", user="root",
                    source_ip="203.0.113.9", source_port=51515, hostname="web01"))
    assert (o["class_uid"], o["activity_id"], o["type_uid"]) == (3002, 1, 300201)
    assert (o["status_id"], o["severity_id"], o["category_uid"]) == (2, 4, 3)
    assert o["user"] == {"name": "root"}
    assert o["src_endpoint"] == {"ip": "203.0.113.9", "port": 51515}
    assert o["device"] == {"hostname": "web01"}
    assert o["time"] == int(TS.timestamp() * 1000)
    assert o["metadata"]["version"] == "1.3.0"


def test_cloudtrail_access_key_creation_is_account_change():
    o = to_ocsf(_ev(category="cloud", log_type="cloudtrail", action="success", user="mary",
                    parsed_fields={"eventName": "CreateAccessKey", "eventSource": "iam.amazonaws.com"}))
    assert (o["class_uid"], o["activity_id"]) == (3001, 1)
    assert o["actor"] == {"user": {"name": "mary"}}


def test_cloudtrail_and_k8s_api_calls_are_api_activity():
    o = to_ocsf(_ev(category="cloud", log_type="cloudtrail", action="success",
                    parsed_fields={"eventName": "DescribeInstances", "eventSource": "ec2.amazonaws.com",
                                   "awsRegion": "us-east-1"}))
    assert (o["class_uid"], o["activity_name"], o["type_uid"]) == (6003, "Read", 600302)
    assert o["api"] == {"operation": "DescribeInstances", "service": {"name": "ec2.amazonaws.com"}}
    assert o["cloud"] == {"provider": "AWS", "region": "us-east-1"}
    k = to_ocsf(_ev(category="process", log_type="k8s_audit", parsed_fields={"verb": "delete"}))
    assert (k["class_uid"], k["activity_id"]) == (6003, 4)


def test_okta_mfa_reset_is_mfa_factor_disable():
    o = to_ocsf(_ev(category="authentication", log_type="okta",
                    parsed_fields={"eventType": "user.mfa.factor.reset_all"}))
    assert (o["class_uid"], o["activity_id"]) == (3001, 11)


def test_firewall_block_and_unknown_events():
    o = to_ocsf(_ev(category="network", log_type="iptables", action="blocked",
                    source_ip="198.51.100.7", destination_ip="10.0.0.5", destination_port=22))
    assert (o["class_uid"], o["activity_name"]) == (4001, "Refuse")
    assert o["dst_endpoint"] == {"ip": "10.0.0.5", "port": 22}
    b = to_ocsf(_ev(category="system", log_type="generic", severity="weird"))
    assert (b["class_uid"], b["severity_id"], b["type_uid"]) == (0, 0, 0)
    assert all(v is not None for v in b.values())
