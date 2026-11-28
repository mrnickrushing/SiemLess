"""
Linux auditd parser.

One audit *event* is several records sharing ``msg=audit(<epoch>:<serial>)``
(SYSCALL, EXECVE, CWD, PATH…, PROCTITLE, EOE). :func:`parse_auditd_text`
groups records by serial into one SiemLess event; a single line on its own is
also accepted (e.g. streamed over syslog).

Field names stay as auditd writes them (``type``, ``a0``…``aN``, ``exe``,
``comm``, ``key``, ``name``, ``nametype``…) so SigmaHQ's ``service: auditd``
rules match unchanged; when a key appears in several records the value
becomes a list (any element can match). Hex-encoded values (EXECVE args,
PROCTITLE, PATH names) are decoded. ``SYSCALL`` holds the syscall name, and
execve events also get Sysmon-style ``Image`` / ``CommandLine`` /
``CurrentDirectory`` / ``User`` fields plus ``sigma_category:
process_creation`` so Linux process_creation Sigma rules apply too.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

# Header parsing is done by hand (see _split_header) and key=value scanning
# only starts at word boundaries: both run in linear time on hostile input
# (CodeQL flagged the earlier single-regex forms as polynomial).
_RE_MSG = re.compile(r"msg=audit\((\d{1,20}(?:\.\d{1,9})?):(\d{1,20})\):")
MAX_RECORD_LEN = 65536
_HEX_DIGITS = frozenset("0123456789ABCDEF")


def _is_hex(value: str) -> bool:
    """auditd hex encoding: an even number of upper-case hex digits (no regex)."""
    return bool(value) and len(value) % 2 == 0 and all(c in _HEX_DIGITS for c in value)
# (record type, key pattern) whose unquoted values auditd hex-encodes
_HEX_FIELDS = (("EXECVE", re.compile(r"a\d+$")), ("PROCTITLE", re.compile(r"proctitle$")),
               ("PATH", re.compile(r"name$")), ("CWD", re.compile(r"cwd$")))

# x86_64 syscall numbers that matter for detection (arch=c000003e)
_SYSCALLS_X86_64 = {
    0: "read", 1: "write", 2: "open", 4: "stat", 41: "socket", 42: "connect", 43: "accept", 49: "bind",
    50: "listen", 56: "clone", 57: "fork", 58: "vfork", 59: "execve", 62: "kill", 82: "rename",
    83: "mkdir", 84: "rmdir", 86: "link", 87: "unlink", 88: "symlink", 90: "chmod", 92: "chown",
    101: "ptrace", 105: "setuid", 106: "setgid", 113: "setreuid", 117: "setresuid", 157: "prctl",
    165: "mount", 175: "init_module", 176: "delete_module", 257: "openat", 263: "unlinkat",
    268: "fchmodat", 313: "finit_module", 322: "execveat",
}
_SYSCALLS_AARCH64 = {56: "openat", 221: "execve", 203: "connect", 200: "bind", 117: "ptrace", 105: "init_module"}


def is_auditd_text(text: str) -> bool:
    return "msg=audit(" in text and "type=" in text


def _decode(value: str, rtype: str, key: str, quoted: bool) -> str:
    if quoted or not _is_hex(value):
        return value
    if not any(rtype == t and rx.match(key) for t, rx in _HEX_FIELDS):
        return value
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return value
    text = raw.decode("utf-8", errors="replace")
    return text.replace("\x00", " ").strip() if rtype in ("PROCTITLE", "EXECVE") else text


def _is_word(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _iter_kv(text: str):
    """
    Yield (key, value, quoted) for each ``key=value`` / ``key="v"`` / ``key='v'``.

    A single left-to-right scan (each character is visited a bounded number of
    times), so hostile records can't trigger regex backtracking. Same rules as
    the old pattern ``(?<!\\w)(\\w+)=("([^"]*)"|'([^']*)'|(\\S+))``.
    """
    i, n = 0, len(text)
    while i < n:
        if not _is_word(text[i]):
            i += 1
            continue
        start = i
        while i < n and _is_word(text[i]):
            i += 1
        if i >= n or text[i] != "=":
            continue  # a bare word, not a key
        key = text[start:i]
        i += 1  # skip '='
        if i < n and text[i] in "\"'":
            quote = text[i]
            end = text.find(quote, i + 1)
            if end >= 0:
                yield key, text[i + 1:end], True
                i = end + 1
                continue
        end = i
        while end < n and not text[end].isspace():
            end += 1
        if end > i:
            yield key, text[i:end], False
        i = end


def _split_header(text: str) -> Optional[tuple]:
    """Split '[node=N ]type=T msg=audit(TS:SERIAL): body' without backtracking."""
    node = None
    if text.startswith("node="):
        end = text.find(" ")
        if end < 0:
            return None
        node, text = text[5:end], text[end:].lstrip()
    if not text.startswith("type="):
        return None
    end = text.find(" ")
    if end < 0:
        return None
    rtype, rest = text[5:end], text[end:].lstrip()
    if not rtype or not (rtype.replace("_", "").isalnum()):
        return None
    m = _RE_MSG.match(rest)
    if not m:
        return None
    return node, rtype, m.group(1), m.group(2), rest[m.end():].lstrip()


def parse_record(line: str) -> Optional[dict]:
    """Parse one audit record line (syslog prefixes are tolerated)."""
    idx = line.find("type=")
    node_idx = line.find("node=")
    if 0 <= node_idx < idx:
        idx = node_idx
    if idx < 0:
        return None
    header = _split_header(line[idx:idx + MAX_RECORD_LEN].strip())
    if header is None:
        return None
    node, rtype, ts, serial, body_text = header
    body = body_text.split("\x1d", 1)  # enriched (ALL CAPS) part after GS
    fields: dict[str, Any] = {}
    for part_index, part in enumerate(body):
        for key, value, quoted in _iter_kv(part):
            if part_index == 1 and key.lower() == key:
                key = key + "_enriched"
            fields[key] = _decode(value, rtype, key, quoted)
    return {"type": rtype, "ts": float(ts), "serial": serial,
            "node": node, "fields": fields, "raw": line.strip()}


def _merge(records: list[dict]) -> dict:
    merged: dict[str, Any] = {"type": []}
    argv: dict[int, str] = {}
    for rec in records:
        rtype = rec["type"]
        if rtype not in merged["type"]:
            merged["type"].append(rtype)
        for key, value in rec["fields"].items():
            if rtype == "SYSCALL" and re.fullmatch(r"a[0-3]", key):
                merged[f"syscall_{key}"] = value  # raw pointer args, not argv
                continue
            if rtype == "EXECVE" and re.fullmatch(r"a\d+", key):
                argv[int(key[1:])] = value
            if key in merged and merged[key] != value:
                existing = merged[key] if isinstance(merged[key], list) else [merged[key]]
                if value not in existing:
                    existing.append(value)
                merged[key] = existing
            else:
                merged[key] = value
    if len(merged["type"]) == 1:
        merged["type"] = merged["type"][0]
    if argv:
        merged["argv"] = [argv[i] for i in sorted(argv)]
    return merged


def _event_from_records(records: list[dict]) -> dict:
    f = _merge(records)
    first = records[0]
    arch = str(f.get("arch") or "")
    table = _SYSCALLS_AARCH64 if arch.startswith("c00000b7") else _SYSCALLS_X86_64
    syscall_num = f.get("syscall")
    if isinstance(syscall_num, str) and syscall_num.isdigit():
        f["SYSCALL"] = table.get(int(syscall_num), syscall_num)
    elif syscall_num:
        f["SYSCALL"] = syscall_num

    types = f["type"] if isinstance(f["type"], list) else [f["type"]]
    is_exec = "EXECVE" in types or f.get("SYSCALL") in ("execve", "execveat")
    command_line = " ".join(f["argv"]) if f.get("argv") else (f.get("proctitle") if isinstance(f.get("proctitle"), str) else None)
    exe = f.get("exe") if isinstance(f.get("exe"), str) else None
    user = f.get("UID") or f.get("uid")
    if isinstance(user, list):
        user = user[0]
    if is_exec:
        f["sigma_category"] = "process_creation"
        f["Image"] = exe
        f["CommandLine"] = command_line
        if isinstance(f.get("cwd"), str):
            f["CurrentDirectory"] = f["cwd"]
        f["User"] = user
        f["ProcessId"] = f.get("pid")
        f["ParentProcessId"] = f.get("ppid")
    f["os"] = "linux"
    f["audit_serial"] = first["serial"]

    success = f.get("success")
    action = None if success is None else ("success" if success == "yes" else "failed")
    key = f.get("key")
    summary = (f"Executed: {command_line or exe}" if is_exec
               else f"{', '.join(types)} {f.get('SYSCALL') or ''} by {f.get('comm') or exe or 'unknown'}".strip())
    if key and key != "(null)":
        summary += f" [key={key}]"
    return {
        "timestamp": datetime.fromtimestamp(first["ts"], tz=timezone.utc),
        "hostname": first.get("node"),
        "user": str(user) if user is not None else None,
        "process": exe[:255] if exe else (f.get("comm") if isinstance(f.get("comm"), str) else None),
        "action": action,
        "message": summary[:2000],
        "severity": "low",
        "category": "endpoint",
        "log_type": "auditd",
        "parsed_fields": f,
        "raw_log": "\n".join(r["raw"] for r in records),
    }


def parse_auditd_text(text: str) -> list[dict]:
    """Group a block of audit lines into one parsed event per audit serial."""
    groups: dict[tuple, list[dict]] = {}
    order: list[tuple] = []
    for line in text.splitlines():
        rec = parse_record(line)
        if rec is None or rec["type"] == "EOE":
            continue
        key = (rec.get("node"), rec["serial"])
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(rec)
    return [_event_from_records(groups[k]) for k in order]
