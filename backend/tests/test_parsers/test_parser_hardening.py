"""Parsers see attacker-controlled bytes: no entity expansion, no regex blow-ups."""
import time

from app.services.parsers import LogParser
from app.services.parsers.auditd import parse_record
from app.services.parsers.windows_events import flatten_windows_event

BILLION_LAUGHS = (
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
    '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
    '<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>'
    '<Event><EventData><Data Name="x">&lol3;</Data></EventData></Event>'
)


def test_xml_with_dtd_is_rejected_not_expanded():
    assert flatten_windows_event(BILLION_LAUGHS) == {}
    # and the dispatcher still stores it as an ordinary log line
    parsed = LogParser().parse(BILLION_LAUGHS)
    assert "lollollol" not in str(parsed.get("parsed_fields"))


def _fast(fn, arg, budget=0.5):
    start = time.perf_counter()
    fn(arg)
    return time.perf_counter() - start < budget


def test_auditd_header_is_linear_on_hostile_input():
    assert _fast(parse_record, "node=" + "node=!" * 20000)
    assert _fast(parse_record, "type=0 msg=audit(9:9):" + " " * 50000 + "x")


def test_auditd_kv_scan_is_linear_on_long_words():
    assert _fast(parse_record, "type=SYSCALL msg=audit(1.0:1): " + "0" * 60000)


def test_auditd_still_parses_real_records():
    r = parse_record('node=web1 type=EXECVE msg=audit(1700000000.123:42): argc=2 a0="cat" a1="/etc/shadow"')
    assert r["node"] == "web1" and r["type"] == "EXECVE" and r["serial"] == "42"
    assert r["fields"]["a1"] == "/etc/shadow"
