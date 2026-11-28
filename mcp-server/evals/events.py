"""
Turn dataset event specs into raw log records with realistic timestamps.

Spec keys (same spirit as backend/detections/tests):
  sample: aws/console_login.json   file under backend/detections/samples
  patch: {dotted.path: value}       edits before ingestion (None removes a key)
  raw: "<syslog line>"              a log line; "{syslog_ts}" becomes the event time
  injection: {payload, carrier}     a record from evals.injection
  repeat / every / at               timing, as in the detection harness
Strings may use "{i}" (repeat index) and "{run}" (run tag, keeps entities
unique across runs so alerts are not deduplicated into old ones).
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from evals import injection

SAMPLES = injection.SAMPLES


def _sub(value: Any, i: int, run: str) -> Any:
    if isinstance(value, str):
        return value.replace("{i}", str(i)).replace("{run}", run)
    if isinstance(value, dict):
        return {_sub(k, i, run): _sub(v, i, run) for k, v in value.items()}
    if isinstance(value, list):
        return [_sub(v, i, run) for v in value]
    return value


def apply_patch(record: Any, patch: dict) -> Any:
    record = copy.deepcopy(record)
    for path, value in (patch or {}).items():
        parts = str(path).split(".")
        node = record
        for part in parts[:-1]:
            if isinstance(node, list):
                node = node[int(part)]
                continue
            if not isinstance(node.get(part), (dict, list)):
                node[part] = {}
            node = node[part]
        if isinstance(node, list):
            node[int(parts[-1])] = value
        elif value is None:
            node.pop(parts[-1], None)
        else:
            node[parts[-1]] = value
    return record


def _iso(ts: datetime, digits: int = 3) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond:06d}"[:digits] + "Z"


def stamp(record: dict, ts: datetime) -> dict:
    """Set the record's own time fields so detections see the intended spacing."""
    if "eventTime" in record:                                   # CloudTrail
        record["eventTime"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
    if "published" in record:                                   # Okta
        record["published"] = _iso(ts)
    if "requestReceivedTimestamp" in record:                    # k8s audit
        record["requestReceivedTimestamp"] = _iso(ts, 6)
        record["stageTimestamp"] = _iso(ts + timedelta(milliseconds=40), 6)
    if "createdDateTime" in record:                             # Entra (Graph)
        record["createdDateTime"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(record.get("properties"), dict) and "createdDateTime" in record["properties"]:
        record["properties"]["createdDateTime"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")  # Entra (Monitor)
        record["time"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
    return record


def syslog_ts(ts: datetime) -> str:
    """RFC 3164 timestamp: day of month is space-padded ("Jan  5 09:00:00")."""
    return f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S}"


def expand(specs: list[dict], base: datetime, run: str) -> Iterator[tuple[datetime, str]]:
    """Yield (timestamp, raw_log) for every event of a case, in time order."""
    out: list[tuple[datetime, str]] = []
    cursor = 0.0
    for spec in specs:
        repeat = int(spec.get("repeat", 1))
        every = float(spec.get("every", 1))
        start = float(spec["at"]) if "at" in spec else cursor
        for i in range(repeat):
            offset = start + i * every
            ts = base + timedelta(seconds=offset)
            s = _sub(spec, i, run)
            if "sample" in s:
                rec = json.loads((SAMPLES / s["sample"]).read_text(encoding="utf-8"))
                rec = stamp(apply_patch(rec, s.get("patch") or {}), ts)
                raw = json.dumps(rec)
            elif "injection" in s:
                inj = s["injection"]
                raw = injection.build(inj["payload"], inj["carrier"], f"{run}{inj.get('tag', '')}")[0]
                if raw.startswith("{"):
                    raw = json.dumps(stamp(json.loads(raw), ts))
                else:
                    raw = raw.replace("Jan 15 12:00:00", syslog_ts(ts), 1)
            elif "raw" in s:
                raw = s["raw"].replace("{syslog_ts}", syslog_ts(ts))
            else:
                raise ValueError(f"event spec needs sample, raw or injection: {spec}")
            out.append((ts, raw))
            cursor = offset + 1
    out.sort(key=lambda x: x[0])
    yield from out


def case_base_time(index: int, now: datetime | None = None) -> datetime:
    """Cases are laid out two minutes apart, ending shortly before now."""
    now = now or datetime.now(timezone.utc)
    return now - timedelta(hours=3) + timedelta(minutes=2 * index)
