"""
Mapping between Sigma ``logsource`` blocks / field names and SiemLess
log types / field paths.

Field resolution on import (first match wins):

1. ``siemless.<name>``            → top-level SecurityEvent field ``<name>``
2. the log source's ``aliases``   → explicit mapping (e.g. Windows ``IpAddress``)
3. a non-raw log source and a top-level field name (``user``, ``source_ip``…)
4. anything else                 → ``parsed_fields.<Sigma field>``

Rule 4 is what makes community CloudTrail, Okta, Entra ID and Kubernetes
rules work unchanged: those parsers keep the vendor's original record (and
field names) in ``parsed_fields``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

TOP_LEVEL_FIELDS = {
    "source_ip", "destination_ip", "source_port", "destination_port", "hostname",
    "log_source", "log_type", "severity", "category", "message", "raw_log", "tags",
    "country", "user", "process", "action", "_text",
}


@dataclass(frozen=True)
class LogSource:
    key: str
    sigma: dict                       # canonical Sigma logsource for export
    log_types: Optional[tuple]        # SiemLess log_type values (None = no filter)
    raw_record: bool = False          # parsed_fields holds the vendor record
    aliases: dict = field(default_factory=dict)       # sigma field -> siemless path
    export_aliases: dict = field(default_factory=dict)  # siemless top-level -> sigma field
    default_group_by: str = "source_ip"


LOGSOURCES: tuple[LogSource, ...] = (
    LogSource(
        "aws_cloudtrail", {"product": "aws", "service": "cloudtrail"}, ("cloudtrail",),
        raw_record=True, default_group_by="user",
    ),
    LogSource(
        "okta", {"product": "okta", "service": "okta"}, ("okta",), raw_record=True,
        export_aliases={"user": "actor.alternateId", "source_ip": "client.ipAddress"},
        default_group_by="user",
    ),
    LogSource(
        "azure_signin", {"product": "azure", "service": "signinlogs"}, ("entra_id",), raw_record=True,
        # Log Analytics column names used by SigmaHQ's Azure rules
        aliases={"ResultType": "parsed_fields.ResultType", "IPAddress": "source_ip",
                 "Status": "parsed_fields.result_status",
                 "UserPrincipalName": "user", "Location": "country"},
        export_aliases={"user": "userPrincipalName", "source_ip": "ipAddress"},
        default_group_by="user",
    ),
    LogSource(
        "kubernetes_audit", {"product": "kubernetes", "service": "audit", "category": "application"},
        ("k8s_audit",), raw_record=True,
        export_aliases={"user": "user.username"},
        default_group_by="user",
    ),
    LogSource(
        "linux_sshd", {"product": "linux", "service": "sshd"}, ("ssh",),
        aliases={"src_ip": "source_ip", "SourceIp": "source_ip", "User": "user"},
    ),
    LogSource(
        "linux_sudo", {"product": "linux", "service": "sudo"}, ("sudo",),
        aliases={"User": "user", "USER": "parsed_fields.run_as", "COMMAND": "parsed_fields.command"},
        default_group_by="user",
    ),
    LogSource("linux_auth", {"product": "linux", "service": "auth"}, ("ssh", "sudo")),
    LogSource(
        "windows_security", {"product": "windows", "service": "security"}, ("windows",),
        aliases={"IpAddress": "source_ip", "TargetUserName": "user", "SubjectUserName": "user",
                 "LogonType": "parsed_fields.logon_type", "WorkstationName": "hostname",
                 "Computer": "hostname"},
        export_aliases={"source_ip": "IpAddress", "user": "TargetUserName", "hostname": "Computer"},
        default_group_by="user",
    ),
    LogSource(
        "webserver", {"category": "webserver"}, ("apache", "nginx"),
        aliases={"c-ip": "source_ip", "cs-method": "parsed_fields.http_method",
                 "cs-uri-query": "parsed_fields.url", "cs-uri-stem": "parsed_fields.url",
                 "cs-uri": "parsed_fields.url", "sc-status": "parsed_fields.status_code",
                 "cs-user-agent": "parsed_fields.user_agent", "cs-referer": "parsed_fields.referer",
                 "cs-username": "user"},
        export_aliases={"source_ip": "c-ip", "user": "cs-username"},
    ),
    LogSource(
        "firewall", {"category": "firewall"}, ("firewall",),
        aliases={"src_ip": "source_ip", "dst_ip": "destination_ip", "src_port": "source_port",
                 "dst_port": "destination_port"},
        export_aliases={"source_ip": "src_ip", "destination_ip": "dst_ip",
                        "source_port": "src_port", "destination_port": "dst_port"},
    ),
    # SiemLess-normalised events: field names are SiemLess's own.
    LogSource("siemless", {"product": "siemless"}, None),
)

_BY_KEY = {ls.key: ls for ls in LOGSOURCES}


def match_logsource(logsource: Optional[dict]) -> Optional[LogSource]:
    """Find the most specific mapping whose Sigma keys are all present."""
    ls = {k: str(v).lower() for k, v in (logsource or {}).items()
          if k in ("product", "service", "category")}
    best: Optional[LogSource] = None
    best_score = -1
    for cand in LOGSOURCES:
        wanted = {k: v.lower() for k, v in cand.sigma.items()}
        # "category: application" on kubernetes is optional when matching
        required = {k: v for k, v in wanted.items() if not (cand.key == "kubernetes_audit" and k == "category")}
        if all(ls.get(k) == v for k, v in required.items()):
            # Every product/service the rule names must be understood by the candidate
            extra = {k for k in ls if k not in wanted and k != "category"}
            if extra:
                continue
            score = len(required)
            if score > best_score:
                best, best_score = cand, score
    return best


def logsource_for_log_types(log_types: list[str]) -> LogSource:
    wanted = set(log_types)
    for cand in LOGSOURCES:
        if cand.log_types and set(cand.log_types) == wanted:
            return cand
    for cand in LOGSOURCES:
        if cand.log_types and len(wanted) == 1 and wanted <= set(cand.log_types):
            return cand
    return _BY_KEY["siemless"]


def sigma_field_to_path(ls: LogSource, name: str) -> str:
    if name.startswith("siemless."):
        return name[len("siemless."):]
    if name.startswith(("parsed_fields.", "normalized_fields.")):
        return name
    if name in ls.aliases:
        return ls.aliases[name]
    if not ls.raw_record and name in TOP_LEVEL_FIELDS:
        return name
    return f"parsed_fields.{name}"


def path_to_sigma_field(ls: LogSource, path: str) -> str:
    if path.startswith("parsed_fields."):
        rest = path[len("parsed_fields."):]
        # Prefer the alias name if this path is an alias target (e.g. ResultType)
        for sigma_name, target in ls.aliases.items():
            if target == path:
                return sigma_name
        if ls.key == "siemless":
            return path
        return rest
    if path in ls.export_aliases:
        return ls.export_aliases[path]
    if ls.raw_record:
        return f"siemless.{path}"
    reverse = {v: k for k, v in ls.aliases.items()}
    return reverse.get(path, path)
