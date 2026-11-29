"""
Declarative parsers from content packs. No code from a pack ever runs: a
parser is data (which records it matches, and how fields map), interpreted here.

    id: paloalto-traffic
    log_type: paloalto
    format: csv            # json | csv | regex
    prefix: '^(?:<\\d+>)?\\w{3}\\s+\\d+\\s+[\\d:]+\\s+(?P<_host>\\S+)\\s+'   # csv/regex: optional header
    delimiter: ','
    columns: [future_use, receive_time, serial, type, ...]
    match: {equals: {type: TRAFFIC}, all_keys: [src]}
    fields:
      timestamp: receive_time
      source_ip: src
      message: "{subtype} {src} -> {dst}:{dport}"
      action: {from: action, map: {allow: allowed, deny: blocked}, default: unknown}
    timestamp_format: "%Y/%m/%d %H:%M:%S"
"""
from __future__ import annotations

import csv
import re
import threading
from datetime import datetime, timezone
from typing import Any, Literal, Optional, Union

import re2
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.services.parsers._util import parse_ts, valid_ip

_NESTED_QUANTIFIER = re.compile(r"\([^()]*[+*}][^()]*\)[+*{]")
_TEMPLATE = re.compile(r"\{([A-Za-z0-9_.@-]+)\}")
EVENT_FIELDS = ("timestamp", "source_ip", "destination_ip", "source_port", "destination_port", "hostname",
                "user", "process", "action", "message", "category", "severity", "country")
SEVERITIES = ("low", "medium", "high", "critical")


_RE2_OPTIONS = re2.Options()
_RE2_OPTIONS.log_errors = False


def _safe_regex(pattern: str):
    """
    Pack regexes come from uploaded files, so they run on RE2 (linear time, no
    catastrophic backtracking) rather than Python's backtracking engine. RE2 has
    no backreferences or lookarounds; patterns that need them are refused.
    """
    if _NESTED_QUANTIFIER.search(pattern):
        raise ValueError(f"regex has a nested quantifier (catastrophic backtracking risk): {pattern[:80]}")
    try:
        return re2.compile(pattern, options=_RE2_OPTIONS)
    except re2.error as exc:
        raise ValueError(f"regex is not supported (RE2 syntax, no backreferences or lookarounds): {exc}") from None


def _ip(value: Any) -> Optional[str]:
    """An IP, also from "1.2.3.4:5678" / "[2001:db8::1]:443" (O365 ClientIP, proxies)."""
    if value in (None, ""):
        return None
    text = str(value).strip()
    ip = valid_ip(text)
    if ip:
        return ip
    if text.startswith("[") and "]" in text:
        return valid_ip(text[1:text.index("]")])
    if text.count(":") == 1:
        return valid_ip(text.split(":", 1)[0])
    return None


def dig(obj: Any, path: str) -> Any:
    if isinstance(obj, dict) and path in obj:
        return obj[path]
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


class Mapped(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    from_: Optional[str] = Field(None, alias="from")
    map: dict[str, Any] = Field(default_factory=dict)
    default: Any = None
    value: Any = None


FieldSpec = Union[str, Mapped]


class MatchSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    all_keys: list[str] = Field(default_factory=list)
    equals: dict[str, Any] = Field(default_factory=dict)
    regex: dict[str, str] = Field(default_factory=dict)


class ParserSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{2,80}$")
    log_type: str = Field(..., pattern=r"^[a-z0-9_]{2,40}$")
    format: Literal["json", "csv", "regex"]
    prefix: Optional[str] = None
    pattern: Optional[str] = None
    delimiter: str = ","
    columns: list[str] = Field(default_factory=list)
    match: MatchSpec = Field(default_factory=MatchSpec)
    fields: dict[str, FieldSpec] = Field(default_factory=dict)
    timestamp_format: Optional[str] = None
    category: FieldSpec = "system"

    @field_validator("fields")
    @classmethod
    def _known_fields(cls, v):
        unknown = set(v) - set(EVENT_FIELDS)
        if unknown:
            raise ValueError(f"unknown event fields {sorted(unknown)}; allowed: {EVENT_FIELDS}")
        return v

    @model_validator(mode="after")
    def _shape(self):
        if self.format == "csv" and not self.columns:
            raise ValueError("csv parsers need columns")
        if self.format == "regex" and not self.pattern:
            raise ValueError("regex parsers need a pattern")
        if self.format == "json" and not (self.match.all_keys or self.match.equals):
            raise ValueError("json parsers need match.all_keys or match.equals so they cannot claim every record")
        for p in filter(None, [self.prefix, self.pattern, *self.match.regex.values()]):
            _safe_regex(p)
        return self


class DeclarativeParser:
    def __init__(self, spec: ParserSpec, pack_id: str):
        self.spec, self.pack_id = spec, pack_id
        self._prefix = _safe_regex(spec.prefix) if spec.prefix else None
        self._pattern = _safe_regex(spec.pattern) if spec.pattern else None
        self._match_rx = {k: _safe_regex(v) for k, v in spec.match.regex.items()}

    # -- matching -----------------------------------------------------------
    def _matches(self, rec: dict) -> bool:
        m = self.spec.match
        if any(dig(rec, k) is None for k in m.all_keys):
            return False
        for k, v in m.equals.items():
            got = dig(rec, k)
            if (got not in v) if isinstance(v, list) else (str(got) != str(v)):
                return False
        return all(rx.search(str(dig(rec, k) or "")) for k, rx in self._match_rx.items())

    def record_from_text(self, line: str) -> Optional[dict]:
        rec: dict = {}
        body = line
        if self._prefix:
            pm = self._prefix.match(line)
            if not pm:
                return None
            rec.update({k: v for k, v in pm.groupdict().items() if v is not None})
            body = line[pm.end():]
        if self.spec.format == "regex":
            mm = self._pattern.search(body)
            if not mm:
                return None
            rec.update({k: v for k, v in mm.groupdict().items() if v is not None})
        elif self.spec.format == "csv":
            try:
                row = next(csv.reader([body], delimiter=self.spec.delimiter))
            except (csv.Error, StopIteration):
                return None
            if len(row) < len(self.spec.columns) // 2:
                return None
            rec.update({c: (row[i] if i < len(row) else None) for i, c in enumerate(self.spec.columns)})
        else:
            return None
        return rec if self._matches(rec) else None

    def matches_json(self, rec: Any) -> bool:
        return self.spec.format == "json" and isinstance(rec, dict) and self._matches(rec)

    # -- mapping ------------------------------------------------------------
    def _value(self, rec: dict, spec: FieldSpec) -> Any:
        if isinstance(spec, Mapped):
            if spec.value is not None:
                return spec.value
            raw = dig(rec, spec.from_) if spec.from_ else None
            if raw is None:
                return spec.default
            return spec.map.get(str(raw), spec.map.get(str(raw).lower(), spec.default if spec.map else raw))
        if "{" in spec:
            return _TEMPLATE.sub(lambda m: "" if dig(rec, m.group(1)) is None else str(dig(rec, m.group(1))), spec)
        return dig(rec, spec)

    def parse(self, rec: dict) -> dict:
        out: dict[str, Any] = {"log_type": self.spec.log_type}
        for name, fspec in self.spec.fields.items():
            out[name] = self._value(rec, fspec)
        out["category"] = self._value(rec, self.spec.category) or "system"
        ts = out.get("timestamp")
        if isinstance(ts, str) and self.spec.timestamp_format:
            try:
                ts = datetime.strptime(ts, self.spec.timestamp_format).replace(tzinfo=timezone.utc)
            except ValueError:
                ts = None
        out["timestamp"] = parse_ts(ts) if ts is not None else None
        for ip in ("source_ip", "destination_ip"):
            out[ip] = _ip(out.get(ip))
        for port in ("source_port", "destination_port"):
            try:
                out[port] = int(out[port]) if out.get(port) not in (None, "") else None
            except (TypeError, ValueError):
                out[port] = None
        sev = str(out.get("severity") or "").lower()
        out["severity"] = sev if sev in SEVERITIES else "low"
        if isinstance(out.get("message"), str):
            out["message"] = out["message"][:2000]
        out["parsed_fields"] = {**rec, "pack": self.pack_id, "pack_parser": self.spec.id}
        return {k: v for k, v in out.items() if v not in (None, "")} | {"parsed_fields": out["parsed_fields"]}


class _Registry:
    """Parsers of installed packs. Thread-safe swap; the dispatcher reads a snapshot."""

    def __init__(self):
        self._lock = threading.Lock()
        self._by_pack: dict[str, list[DeclarativeParser]] = {}
        self.json: tuple[DeclarativeParser, ...] = ()
        self.text: tuple[DeclarativeParser, ...] = ()

    def _rebuild(self) -> None:
        allp = [p for ps in self._by_pack.values() for p in ps]
        self.json = tuple(p for p in allp if p.spec.format == "json")
        self.text = tuple(p for p in allp if p.spec.format != "json")

    def set_pack(self, pack_id: str, specs: list[ParserSpec]) -> None:
        with self._lock:
            self._by_pack[pack_id] = [DeclarativeParser(s, pack_id) for s in specs]
            self._rebuild()

    def remove_pack(self, pack_id: str) -> None:
        with self._lock:
            self._by_pack.pop(pack_id, None)
            self._rebuild()

    def replace_all(self, packs: dict[str, list[ParserSpec]]) -> None:
        with self._lock:
            self._by_pack = {pid: [DeclarativeParser(s, pid) for s in specs] for pid, specs in packs.items()}
            self._rebuild()

    def packs(self) -> list[str]:
        return sorted(self._by_pack)


registry = _Registry()
