"""
Network security monitoring: Zeek logs (JSON) and Suricata EVE JSON.

* **Zeek**: the log type (conn, dns, http, ssl, ssh, notice, files, x509,
  weird) comes from ``_path`` when the writer adds it, otherwise from the
  record's shape. Both flat (``id.orig_h``) and nested (``id: {orig_h}``)
  connection ids are accepted.
* **Suricata**: every EVE ``event_type`` (alert, dns, http, tls, flow, ssh,
  fileinfo, anomaly). Alerts keep signature, SID, category and severity
  (1 = high, 2 = medium, 3 = low).
"""
from __future__ import annotations

from typing import Any

from app.services.parsers._util import parse_ts, valid_ip

_ZEEK_SHAPES = (
    ("notice", ("note",)),
    ("dns", ("query",)),
    ("http", ("method", "uri")),
    ("ssh", ("auth_attempts",)),
    ("ssl", ("server_name",)),
    ("ssl", ("cipher",)),
    ("files", ("fuid", "mime_type")),
    ("x509", ("certificate.subject",)),
    ("weird", ("name", "notice")),
    ("conn", ("conn_state",)),
)


def _port(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _zid(rec: dict, key: str) -> Any:
    if f"id.{key}" in rec:
        return rec[f"id.{key}"]
    ident = rec.get("id")
    return ident.get(key) if isinstance(ident, dict) else None


def is_zeek(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if isinstance(data.get("_path"), str) and "ts" in data:
        return True
    return "ts" in data and "uid" in data and _zid(data, "orig_h") is not None


def _zeek_log(rec: dict) -> str:
    if isinstance(rec.get("_path"), str):
        return rec["_path"]
    for name, keys in _ZEEK_SHAPES:
        if all(k in rec for k in keys):
            return name
    return "zeek"


def parse_zeek(rec: dict) -> dict:
    log = _zeek_log(rec)
    src, dst = valid_ip(_zid(rec, "orig_h")), valid_ip(_zid(rec, "resp_h"))
    sport, dport = _zid(rec, "orig_p"), _zid(rec, "resp_p")
    category, action, severity, user, process = "network", None, "info", None, rec.get("service")
    if log == "conn":
        state = rec.get("conn_state")
        action = "blocked" if state in ("REJ", "S0", "RSTO", "RSTR", "RSTOS0", "SH") else "allowed"
        msg = f"{rec.get('proto', '')} {src}:{sport} -> {dst}:{dport} {state or ''}".strip()
    elif log == "dns":
        action = "query"
        msg = f"DNS {rec.get('qtype_name', '')} {rec.get('query')} -> {rec.get('rcode_name', '')}"
    elif log == "http":
        action = str(rec.get("status_code", "")) or None
        msg = f"HTTP {rec.get('method')} {rec.get('host', '')}{rec.get('uri', '')} {rec.get('status_code', '')}"
    elif log == "ssl":
        action = "established" if rec.get("established") else "attempted"
        msg = f"TLS {rec.get('version', '')} to {rec.get('server_name') or dst}"
    elif log == "ssh":
        category = "authentication"
        ok = rec.get("auth_success")
        action = "success" if ok is True else "failed" if ok is False else None
        severity = "low" if ok is False else "info"
        msg = f"SSH {src} -> {dst} auth {'success' if ok else 'failure' if ok is False else 'unknown'}" \
              f" ({rec.get('auth_attempts', 0)} attempts)"
    elif log == "notice":
        category, severity, action, process = "intrusion", "medium", "notice", rec.get("note")
        msg = f"Zeek notice {rec.get('note')}: {rec.get('msg', '')}"
    else:
        msg = f"Zeek {log}: {src} -> {dst}"
    return {
        "timestamp": parse_ts(rec.get("ts")),
        "source_ip": src, "destination_ip": dst,
        "source_port": _port(sport),
        "destination_port": _port(dport),
        "hostname": rec.get("_node"),  # the Zeek sensor; an HTTP log's "host" is the remote web site
        "user": user, "process": process, "action": action,
        "message": msg[:1000], "severity": severity, "category": category,
        "log_type": "zeek",
        "parsed_fields": {**rec, "zeek_log": log},
    }


_SURICATA_SEVERITY = {1: "high", 2: "medium", 3: "low", 4: "low"}


def is_suricata(data: Any) -> bool:
    return (isinstance(data, dict) and isinstance(data.get("event_type"), str) and "timestamp" in data
            and ("flow_id" in data or "src_ip" in data))


def parse_suricata(rec: dict) -> dict:
    et = rec["event_type"]
    src, dst = valid_ip(rec.get("src_ip")), valid_ip(rec.get("dest_ip"))
    category, severity, action, process, user = "network", "info", None, et, None
    alert = rec.get("alert") or {}
    if et == "alert":
        category = "intrusion"
        severity = _SURICATA_SEVERITY.get(alert.get("severity"), "medium")
        action = alert.get("action") or "allowed"
        process = alert.get("signature")
        msg = f"Suricata [{alert.get('signature_id')}] {alert.get('signature')} ({alert.get('category', '')})"
    elif et == "dns":
        dns = rec.get("dns") or {}
        q = dns.get("rrname") or next((x.get("rrname") for x in dns.get("queries") or [] if isinstance(x, dict)), None)
        msg, action = f"DNS {dns.get('type', '')} {q}", "query"
    elif et == "http":
        h = rec.get("http") or {}
        action = str(h.get("status", "")) or None
        msg = f"HTTP {h.get('http_method')} {h.get('hostname', '')}{h.get('url', '')} {h.get('status', '')}"
    elif et == "tls":
        t = rec.get("tls") or {}
        msg = f"TLS {t.get('version', '')} to {t.get('sni') or dst}"
    elif et == "anomaly":
        severity, category = "low", "intrusion"
        msg = f"Suricata anomaly {(rec.get('anomaly') or {}).get('event', '')}"
    elif et == "ssh":
        msg = f"SSH {src} -> {dst} {((rec.get('ssh') or {}).get('client') or {}).get('software_version', '')}"
    else:
        msg = f"Suricata {et}: {src}:{rec.get('src_port')} -> {dst}:{rec.get('dest_port')} {rec.get('proto', '')}"
    sp, dp = rec.get("src_port"), rec.get("dest_port")
    return {
        "timestamp": parse_ts(rec.get("timestamp")),
        "source_ip": src, "destination_ip": dst,
        "source_port": _port(sp),
        "destination_port": _port(dp),
        "hostname": rec.get("host") or rec.get("in_iface"),
        "user": user, "process": process, "action": action,
        "message": msg[:1000], "severity": severity, "category": category,
        "log_type": "suricata",
        "parsed_fields": rec,
    }



# --- SiemLess endpoint agent events (agent/internal/fim) -------------------------------------

def is_agent_fim(data: Any) -> bool:
    return isinstance(data, dict) and data.get("siemless_agent") == "fim" and "path" in data


def parse_agent_fim(rec: dict) -> dict:
    action = rec.get("action") if rec.get("action") in ("created", "modified", "deleted") else "modified"
    return {
        "timestamp": parse_ts(rec.get("time")),
        "hostname": rec.get("host"),
        "process": "siemless-agent",
        "action": action,
        "message": f"FIM: {rec.get('path')} {action}",
        "severity": "low", "category": "file", "log_type": "fim",
        "parsed_fields": rec,
    }
