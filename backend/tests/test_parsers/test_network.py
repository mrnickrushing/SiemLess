"""Zeek and Suricata parsing through the real dispatcher."""
import json
from pathlib import Path

from app.services.parsers import LogParser

SAMPLES = Path(__file__).resolve().parents[2] / "detections" / "samples" / "network"
P = LogParser()


def _one(name, **patch):
    rec = {**json.loads((SAMPLES / name).read_text()), **patch}
    [parsed] = P.parse_records(rec, log_source="t")
    return P.normalize(parsed), parsed


def test_zeek_conn_nested_and_flat_ids():
    ev, parsed = _one("zeek_conn_rejected.json")
    assert (ev.log_type, ev.action, ev.source_ip, ev.destination_port) == ("zeek", "blocked", "198.51.100.23", 22)
    assert parsed["parsed_fields"]["zeek_log"] == "conn" and ev.hostname == "zeek-sensor-1"
    ev, parsed = _one("zeek_conn_flat.json")
    assert (ev.source_ip, ev.destination_ip, ev.destination_port, ev.action) == ("10.0.5.20", "93.184.216.34", 443, "allowed")


def test_zeek_log_types_by_shape():
    assert _one("zeek_dns.json")[1]["parsed_fields"]["zeek_log"] == "dns"
    ev, parsed = _one("zeek_ssh.json")
    assert (ev.category, ev.action, parsed["parsed_fields"]["zeek_log"]) == ("authentication", "failed", "ssh")
    ev, _ = _one("zeek_notice.json")
    assert (ev.category, ev.process) == ("intrusion", "Scan::Port_Scan")
    # an HTTP log's "host" is the remote site, never our hostname
    http = {"ts": 1.0, "uid": "C1", "id": {"orig_h": "10.0.0.1", "orig_p": 1, "resp_h": "10.0.0.2", "resp_p": 80},
            "method": "GET", "uri": "/", "host": "evil.example", "status_code": 200}
    [p] = P.parse_records(http, log_source="t")
    assert p["parsed_fields"]["zeek_log"] == "http" and p["hostname"] is None


def test_suricata_alert_and_dns():
    ev, _ = _one("suricata_alert.json")
    assert (ev.log_type, ev.category, ev.severity, ev.source_port) == ("suricata", "intrusion", "high", 4444)
    assert "Metasploit" in ev.process and ev.timestamp.year == 2026
    low, _ = _one("suricata_alert.json", alert={"severity": 3, "signature": "x"})
    assert low.severity == "low"
    ev, _ = _one("suricata_dns.json")
    assert ev.action == "query" and ev.message == "DNS query www.example.com"


def test_other_json_is_not_mistaken_for_zeek_or_suricata():
    [p] = P.parse_records({"ts": 1, "message": "app log", "event_type": "login"}, log_source="t")
    assert p.get("log_type") not in ("zeek", "suricata")


def test_json_with_an_event_object_does_not_break_tagging():
    """ECS-style and EDR records carry ``event`` as an object (regression: TypeError unhashable dict)."""
    rec = {"@timestamp": "2026-01-15T10:00:00Z", "message": "x", "event": {"kind": "alert", "category": ["process"]}}
    [parsed] = P.parse_records(rec, log_source="t")
    assert isinstance(P.normalize(parsed).tags, list)
