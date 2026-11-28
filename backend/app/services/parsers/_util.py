"""Small helpers shared by the structured (JSON) cloud / identity parsers."""
import ipaddress
from datetime import datetime, timezone
from typing import Any, Optional


def valid_ip(value: Any) -> Optional[str]:
    """Return ``value`` if it is an IPv4/IPv6 address, else None.

    CloudTrail puts service names such as ``ec2.amazonaws.com`` in
    sourceIPAddress; those must not land in the INET-ish source_ip column.
    """
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def parse_ts(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, tz=timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    # Trim sub-microsecond precision (k8s and Entra emit 7-9 fractional digits)
    if "." in text:
        head, _, tail = text.partition(".")
        frac = ""
        rest = ""
        for i, ch in enumerate(tail):
            if not ch.isdigit():
                rest = tail[i:]
                break
            frac += ch
        text = f"{head}.{frac[:6]}{rest}" if frac else head + rest
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def dig(data: Any, *path: str, default: Any = None) -> Any:
    for key in path:
        if not isinstance(data, dict):
            return default
        data = data.get(key)
        if data is None:
            return default
    return data
