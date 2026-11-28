"""
Structured Windows event log parser (Sysmon, Security, System, PowerShell and
any other channel).

Accepts the shapes Windows logs are actually shipped in:

* **NXLog / Mordor (OTRF Security-Datasets)** — flat JSON with ``EventID``,
  ``Channel`` and the event data fields at the top level.
* **Winlogbeat / Elastic Agent** — ``winlog.event_id``, ``winlog.channel``,
  ``winlog.event_data.*``.
* **EVTX → JSON** (python-evtx / ``evtx_dump``) — ``Event.System`` and
  ``Event.EventData`` (``Data`` as a dict or as ``[{"@Name": ..., "#text": ...}]``).
* **Raw event XML** (``<Event xmlns=...>``), e.g. from ``wevtutil qe /f:xml``.

The event data keeps its original field names (``Image``, ``CommandLine``,
``ParentImage``, ``TargetObject``, ``ScriptBlockText``…) in ``parsed_fields``
so Sigma rules match unchanged, and ``parsed_fields.sigma_category`` carries
the Sigma log-source category derived from the channel and event ID.
"""
from __future__ import annotations

import re


import defusedxml.ElementTree as SafeET
from typing import Any, Optional

from app.services.parsers._util import parse_ts, valid_ip

SYSMON_CATEGORIES = {
    1: "process_creation", 2: "file_change", 3: "network_connection", 5: "process_termination",
    6: "driver_load", 7: "image_load", 8: "create_remote_thread", 9: "raw_access_thread",
    10: "process_access", 11: "file_event", 13: "registry_set", 14: "registry_rename",
    15: "create_stream_hash", 17: "pipe_created", 18: "pipe_created", 19: "wmi_event",
    20: "wmi_event", 21: "wmi_event", 22: "dns_query", 23: "file_delete", 24: "clipboard_capture",
    25: "process_tampering", 26: "file_delete", 27: "file_block_executable", 29: "file_executable_detected",
}
POWERSHELL_CATEGORIES = {4103: "ps_module", 4104: "ps_script", 400: "ps_classic_start",
                         600: "ps_classic_provider_start", 800: "ps_classic_script"}
SECURITY_CATEGORIES = {4688: "process_creation"}

# Channel → log_type. Anything else becomes "windows_event".
_CHANNEL_LOG_TYPES = {
    "security": "windows",
    "system": "windows_system",
    "application": "windows_application",
    "microsoft-windows-powershell/operational": "powershell",
    "windows powershell": "powershell",
    "powershellcore/operational": "powershell",
}

_AUTH_SUCCESS = {4624, 4648, 4768, 4769, 4776}
_AUTH_FAILURE = {4625, 4771}
_NXLOG_EVENT_TYPES = {"INFO", "AUDIT_SUCCESS", "AUDIT_FAILURE", "WARNING", "ERROR", "VERBOSE", "CRITICAL", ""}
_XML_NS = re.compile(r"^\{[^}]*\}")

# NXLog / Winlogbeat metadata that is not event data
_META_KEYS = {
    "@timestamp", "@version", "EventReceivedTime", "SourceModuleName", "SourceModuleType", "port",
    "host", "tags", "Keywords", "SeverityValue", "Severity", "OpcodeValue", "RecordNumber",
    "ExecutionProcessID", "ThreadID", "Opcode", "Task", "Version", "ProviderGuid", "Level",
    "EventType", "EventTypeOrignal", "ActivityID", "Message",
}


def _strip_ns(tag: str) -> str:
    return _XML_NS.sub("", tag)


def _int(value: Any) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Shape detection and flattening
# ---------------------------------------------------------------------------

def is_windows_event(data: Any) -> bool:
    if isinstance(data, str):
        return data.lstrip().startswith("<Event") and "schemas.microsoft.com/win/2004/08/events" in data[:400]
    if not isinstance(data, dict):
        return False
    winlog = data.get("winlog")
    if isinstance(winlog, dict) and ("event_id" in winlog or "channel" in winlog):
        return True
    event = data.get("Event")
    if isinstance(event, dict) and isinstance(event.get("System"), dict):
        return True
    return "EventID" in data and ("Channel" in data or "SourceName" in data or "ProviderName" in data)


def _evtx_data(event_data: Any) -> dict:
    """EventData in its many JSON renderings → {name: value}."""
    out: dict = {}
    if isinstance(event_data, dict):
        data = event_data.get("Data", event_data)
        if isinstance(data, list):
            for i, item in enumerate(data):
                if isinstance(item, dict):
                    name = item.get("@Name") or item.get("Name") or f"Data{i}"
                    out[name] = item.get("#text", item.get("text", item.get("value")))
                else:
                    out[f"Data{i}"] = item
        elif isinstance(data, dict):
            for k, v in data.items():
                if k.startswith("#") or k == "@Name":
                    continue
                out[k] = v.get("#text") if isinstance(v, dict) and "#text" in v else v
        elif data is not None:
            out["Data"] = data
    return out


def _from_evtx_json(event: dict) -> dict:
    system = event.get("System") or {}
    eid = system.get("EventID")
    if isinstance(eid, dict):
        eid = eid.get("#text", eid.get("value"))
    provider = system.get("Provider") or {}
    time_created = system.get("TimeCreated") or {}
    if isinstance(time_created, dict):
        time_created = time_created.get("@SystemTime") or time_created.get("SystemTime")
    fields = _evtx_data(event.get("EventData"))
    fields.update(_evtx_data(event.get("UserData")) if isinstance(event.get("UserData"), dict) else {})
    fields.update({
        "EventID": eid,
        "Channel": system.get("Channel"),
        "Computer": system.get("Computer"),
        "Provider_Name": provider.get("@Name") if isinstance(provider, dict) else provider,
        "TimeCreated": time_created,
    })
    return fields


def _from_winlogbeat(data: dict) -> dict:
    winlog = data["winlog"]
    fields = dict(winlog.get("event_data") or {})
    fields.update(winlog.get("user_data") or {})
    fields.update({
        "EventID": winlog.get("event_id") or (data.get("event") or {}).get("code"),
        "Channel": winlog.get("channel"),
        "Computer": winlog.get("computer_name") or (data.get("host") or {}).get("name"),
        "Provider_Name": winlog.get("provider_name"),
        "TimeCreated": data.get("@timestamp"),
    })
    return fields


def _from_xml(text: str) -> dict:
    # Untrusted input: defusedxml rejects DTDs, entity declarations and
    # external references (billion-laughs / XXE). Event XML never needs them.
    try:
        root = SafeET.fromstring(text, forbid_dtd=True)
    except Exception:  # malformed XML, DTD/entity tricks: not a parseable event
        return {}
    system: dict = {}
    fields: dict = {}
    for child in root:
        tag = _strip_ns(child.tag)
        if tag == "System":
            for el in child:
                name = _strip_ns(el.tag)
                if name == "Provider":
                    system["Provider_Name"] = el.get("Name")
                elif name == "TimeCreated":
                    system["TimeCreated"] = el.get("SystemTime")
                else:
                    system[name] = el.text
        elif tag in ("EventData", "UserData"):
            for i, el in enumerate(child.iter()):
                if el is child:
                    continue
                name = el.get("Name") or _strip_ns(el.tag)
                if name == "Data":
                    name = f"Data{i}"
                if el.text and el.text.strip():
                    fields[name] = el.text
    fields.update({k: v for k, v in system.items() if k in ("EventID", "Channel", "Computer", "Provider_Name", "TimeCreated")})
    return fields


def flatten_windows_event(data: Any) -> dict:
    if isinstance(data, str):
        return _from_xml(data)
    if isinstance(data.get("winlog"), dict):
        return _from_winlogbeat(data)
    if isinstance(data.get("Event"), dict):
        return _from_evtx_json(data["Event"])
    skip = set(_META_KEYS) - {"Message"}
    if "EventTypeOrignal" in data or str(data.get("EventType", "")).upper() not in _NXLOG_EVENT_TYPES:
        # The value is Sysmon's own EventType (SetValue, CreateKey, WmiConsumerEvent…),
        # not NXLog's severity-style EventType
        skip.discard("EventType")
    return {k: v for k, v in data.items() if k not in skip}


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------

def _basename(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    return re.split(r"[\\/]", str(path))[-1] or None


def parse_windows_record(data: Any) -> dict:
    original = data
    fields = flatten_windows_event(data)
    eid = _int(fields.get("EventID"))
    fields["EventID"] = eid
    channel = str(fields.get("Channel") or "")
    ch = channel.lower()
    hostname = fields.get("Computer") or fields.get("Hostname")

    os_name = "linux" if ch.startswith("linux-sysmon") else "windows"
    if "sysmon" in ch:
        log_type = "sysmon"
        category = SYSMON_CATEGORIES.get(eid or -1)
        if eid == 12:
            et = str(fields.get("EventType") or (original.get("EventType") if isinstance(original, dict) else "") or "")
            category = "registry_delete" if "delete" in et.lower() else "registry_add"
    else:
        log_type = _CHANNEL_LOG_TYPES.get(ch, "windows_event")
        category = POWERSHELL_CATEGORIES.get(eid or -1) if log_type == "powershell" else None
        if log_type == "windows":
            category = SECURITY_CATEGORIES.get(eid or -1)

    # Security 4688 uses different names for the same process fields Sigma's
    # process_creation rules expect.
    if log_type == "windows" and eid == 4688:
        fields.setdefault("Image", fields.get("NewProcessName"))
        fields.setdefault("ParentImage", fields.get("ParentProcessName"))
        fields.setdefault("User", fields.get("TargetUserName") or fields.get("SubjectUserName"))
    # NXLog splits the Sysmon User into Domain + AccountName for some events
    if log_type == "sysmon" and not fields.get("User") and isinstance(original, dict) and original.get("AccountName"):
        dom = original.get("Domain")
        fields["User"] = f"{dom}\\{original['AccountName']}" if dom else original["AccountName"]

    fields["sigma_category"] = category
    fields["os"] = os_name

    user = (fields.get("User") or fields.get("TargetUserName") or fields.get("SubjectUserName")
            or fields.get("AccountName") or (original.get("AccountName") if isinstance(original, dict) else None))
    src_ip = valid_ip(fields.get("SourceIp") or fields.get("IpAddress") or fields.get("SourceAddress")
                      or fields.get("ClientAddress"))
    dst_ip = valid_ip(fields.get("DestinationIp") or fields.get("DestAddress"))
    image = fields.get("Image") or fields.get("SourceImage") or fields.get("NewProcessName")

    action = None
    auth_category = None
    if log_type == "windows":
        if eid in _AUTH_SUCCESS:
            action, auth_category = "success", "authentication"
        elif eid in _AUTH_FAILURE:
            action, auth_category = "failed", "authentication"

    message = _summary(log_type, eid, category, fields)
    meta = original if isinstance(original, dict) else {}
    timestamp = _win_ts(
        (fields.get("UtcTime") if log_type == "sysmon" else None)
        or fields.get("TimeCreated") or meta.get("@timestamp") or meta.get("EventTime")
    )

    return {
        "timestamp": timestamp,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": _int(fields.get("SourcePort")),
        "destination_port": _int(fields.get("DestinationPort") or fields.get("DestPort")),
        "hostname": hostname,
        "user": str(user)[:255] if user else None,
        "process": (str(image)[:255] if image else None),
        "action": action,
        "message": message,
        "severity": "medium" if eid in _AUTH_FAILURE else "low",
        "category": auth_category or ("endpoint" if log_type == "sysmon" else "system"),
        "log_type": log_type,
        "parsed_fields": fields,
    }


def _win_ts(value: Any):
    """Sysmon UtcTime / NXLog times look like '2020-07-22 04:00:47.239' (UTC)."""
    if isinstance(value, str) and " " in value and "T" not in value:
        value = value.replace(" ", "T", 1)
        if not value.endswith("Z") and "+" not in value[10:]:
            value += "Z"
    return parse_ts(value)


def _summary(log_type: str, eid: Optional[int], category: Optional[str], f: dict) -> str:
    if category == "process_creation":
        return f"Process created: {f.get('Image')} {f.get('CommandLine') or ''}".strip()[:2000]
    if category == "network_connection":
        return f"{_basename(f.get('Image'))} connected to {f.get('DestinationIp')}:{f.get('DestinationPort')}"
    if category == "process_access":
        return f"{_basename(f.get('SourceImage'))} opened {_basename(f.get('TargetImage'))} ({f.get('GrantedAccess')})"
    if category in ("registry_set", "registry_add", "registry_delete", "registry_rename"):
        return f"Registry {category.split('_')[1]}: {f.get('TargetObject')}"
    if category in ("file_event", "file_delete", "file_change"):
        return f"{_basename(f.get('Image'))} wrote {f.get('TargetFilename')}"
    if category == "dns_query":
        return f"{_basename(f.get('Image'))} resolved {f.get('QueryName')}"
    if category == "create_remote_thread":
        return f"{_basename(f.get('SourceImage'))} created a thread in {_basename(f.get('TargetImage'))}"
    if category == "image_load":
        return f"{_basename(f.get('Image'))} loaded {f.get('ImageLoaded')}"
    if category == "ps_script":
        return ("PowerShell script block: " + str(f.get("ScriptBlockText") or "")[:500]).strip()
    if log_type == "windows_system" and eid == 7045:
        return f"Service installed: {f.get('ServiceName')} -> {f.get('ImagePath')}"
    msg = f.get("Message")
    if msg:
        return str(msg).splitlines()[0][:500]
    return f"{f.get('Channel') or 'Windows'} event {eid}"
