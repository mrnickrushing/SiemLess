"""Okta System Log event parser (``/api/v1/logs`` or log streaming)."""
from typing import Any

from app.services.parsers._util import dig, parse_ts, valid_ip

_SEVERITY = {"DEBUG": "low", "INFO": "low", "WARN": "medium", "ERROR": "high"}
_ACTION = {"SUCCESS": "success", "FAILURE": "failed", "DENY": "deny", "ALLOW": "allow",
           "CHALLENGE": "challenge", "SKIPPED": "skipped", "UNKNOWN": "unknown"}


def is_okta(data: Any) -> bool:
    return (
        isinstance(data, dict)
        and "eventType" in data
        and "actor" in data
        and ("published" in data or "uuid" in data)
    )


def parse_okta(event: dict) -> dict:
    event_type = event.get("eventType", "")
    actor = event.get("actor") or {}
    client = event.get("client") or {}
    geo = client.get("geographicalContext") or {}
    outcome = event.get("outcome") or {}
    result = str(outcome.get("result") or "").upper()

    category = (
        "authentication"
        if event_type.startswith(("user.session", "user.authentication", "policy.evaluate_sign_on"))
        else "identity"
    )
    severity = _SEVERITY.get(str(event.get("severity") or "").upper(), "low")
    if result == "FAILURE" and severity == "low" and category == "authentication":
        severity = "medium"

    parsed_fields = dict(event)
    parsed_fields.update({
        "event_type": event_type,
        "outcome_result": result or None,
        "outcome_reason": outcome.get("reason"),
        "geo_lat": dig(geo, "geolocation", "lat"),
        "geo_lon": dig(geo, "geolocation", "lon"),
        "geo_city": geo.get("city"),
        "geo_country": geo.get("country"),
        "user_agent": dig(client, "userAgent", "rawUserAgent"),
        "targets": [t.get("alternateId") for t in (event.get("target") or []) if isinstance(t, dict)],
    })

    user = actor.get("alternateId") or actor.get("displayName")
    message = event.get("displayMessage") or event_type
    return {
        "timestamp": parse_ts(event.get("published")),
        "source_ip": valid_ip(client.get("ipAddress")),
        "hostname": "okta",
        "user": user,
        "process": event_type,
        "action": _ACTION.get(result, result.lower() or None),
        "message": f"{message} ({user}, {result or 'n/a'})",
        "severity": severity,
        "category": category,
        "country": geo.get("country"),
        "log_type": "okta",
        "parsed_fields": parsed_fields,
    }
