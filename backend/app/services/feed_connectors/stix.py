"""
STIX 2.1 indicators → SiemLess indicators.

Only atomic indicators are turned into IoCs: a pattern made of equality
comparisons joined by OR (``[ipv4-addr:value = '203.0.113.9' OR
domain-name:value = 'evil.example']``). Patterns with AND, FOLLOWEDBY,
qualifiers or other operators describe behaviour, not a single observable,
and are skipped (counted in ``skipped``) rather than guessed at.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

# Bounded quantifiers and a length cap keep matching linear on hostile input.
MAX_PATTERN = 8192
_COMPARISON = re.compile(
    r"""[ \t]{0,16}([a-z0-9][a-z0-9-]{0,63}):([A-Za-z0-9_.'-]{1,128})[ \t]{0,16}=[ \t]{0,16}'((?:[^'\\]|\\.){0,4096})'[ \t]{0,16}""")
_HASHES = {"md5": "hash_md5", "sha-1": "hash_sha1", "sha1": "hash_sha1", "sha-256": "hash_sha256",
           "sha256": "hash_sha256"}
_HIGH_LABELS = {"malicious-activity", "attribution", "compromised"}


@dataclass
class StixResult:
    indicators: list[dict] = field(default_factory=list)
    skipped: int = 0
    revoked: int = 0


def _unescape(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s)


def _map(obj_type: str, path: str, value: str) -> Optional[tuple[str, str]]:
    if obj_type in ("ipv4-addr", "ipv6-addr") and path == "value":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        if net.num_addresses != 1:
            return None  # ranges are not single IoCs
        return "ip", str(net.network_address)
    if obj_type == "domain-name" and path == "value":
        return "domain", value
    if obj_type == "url" and path == "value":
        return "url", value
    if obj_type == "email-addr" and path == "value":
        return "email", value
    if obj_type == "file" and path.startswith("hashes."):
        algo = path[len("hashes."):].strip("'").lower()
        itype = _HASHES.get(algo)
        return (itype, value) if itype else None
    return None


def parse_pattern(pattern: str) -> Optional[list[tuple[str, str]]]:
    """[(indicator_type, value)] for an atomic pattern, None if it is not one."""
    p = (pattern or "").strip()
    if len(p) > MAX_PATTERN:
        return None
    if not (p.startswith("[") and p.endswith("]")) or "] " in p or "FOLLOWEDBY" in p:
        return None
    body = p[1:-1]
    out: list[tuple[str, str]] = []
    pos = 0
    while True:
        m = _COMPARISON.match(body, pos)
        if not m:
            return None
        mapped = _map(m.group(1), m.group(2), _unescape(m.group(3)))
        if mapped is None:
            return None
        out.append(mapped)
        pos = m.end()
        if pos == len(body):
            return out
        if body.startswith("OR", pos):
            pos += 2
            continue
        return None  # AND, or anything else


def _ts(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def indicators_from_objects(objects: list[dict], source_label: str = "stix") -> StixResult:
    res = StixResult()
    for obj in objects or []:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        if obj.get("revoked"):
            res.revoked += 1
            continue
        if obj.get("pattern_type", "stix") != "stix":
            res.skipped += 1
            continue
        pairs = parse_pattern(obj.get("pattern", ""))
        if not pairs:
            res.skipped += 1
            continue
        labels = [str(x) for x in (obj.get("indicator_types") or []) + (obj.get("labels") or [])]
        conf = obj.get("confidence")
        confidence = int(conf) if isinstance(conf, (int, float)) else 60
        severity = str(obj.get("x_severity") or obj.get("x_opencti_severity") or "").lower()
        if severity not in ("low", "medium", "high", "critical"):
            severity = "high" if confidence >= 80 and _HIGH_LABELS & set(labels) else "medium"
        desc = " — ".join(x for x in (obj.get("name"), obj.get("description")) if x)
        for itype, value in pairs:
            res.indicators.append({
                "indicator_type": itype, "value": value, "confidence": confidence, "severity": severity,
                "tags": [source_label, *labels][:20], "description": desc[:4000], "expiry": _ts(obj.get("valid_until")),
                "raw_data": {"stix_id": obj.get("id"), "pattern": obj.get("pattern", "")[:2000],
                             "created_by_ref": obj.get("created_by_ref")},
            })
    return res


def indicators_from_bundle(bundle: dict, source_label: str = "stix") -> StixResult:
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError("not a STIX bundle (type must be 'bundle')")
    return indicators_from_objects(bundle.get("objects") or [], source_label)
