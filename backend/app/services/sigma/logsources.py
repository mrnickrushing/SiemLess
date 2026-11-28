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
    # Extra condition leaves every rule for this log source gets (e.g. the
    # Sysmon-derived sigma_category, or a Windows channel)
    filters: tuple = ()


def _eq(field_name: str, value) -> dict:
    if isinstance(value, (list, tuple)):
        return {"field": field_name, "op": "in", "value": list(value)}
    return {"field": field_name, "op": "equals", "value": value}


def _category_source(category: str, sigma_categories, log_types=("sysmon",), os_name="windows",
                     product="windows", group_by="hostname") -> "LogSource":
    return LogSource(
        f"{product}_{category}", {"product": product, "category": category}, tuple(log_types),
        raw_record=True, export_aliases={"user": "User"},
        default_group_by=group_by,
        filters=(_eq("parsed_fields.sigma_category", sigma_categories), _eq("parsed_fields.os", os_name)),
    )


# Sigma `product: windows` services that are a single event-log channel.
# (security / system / application / sysmon / powershell have their own log types.)
WINDOWS_SERVICE_CHANNELS = {
    "windefend": "Microsoft-Windows-Windows Defender/Operational",
    "codeintegrity-operational": "Microsoft-Windows-CodeIntegrity/Operational",
    "appxdeployment-server": "Microsoft-Windows-AppXDeploymentServer/Operational",
    "firewall-as": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "msexchange-management": "MSExchange Management",
    "bits-client": "Microsoft-Windows-Bits-Client/Operational",
    "dns-client": "Microsoft-Windows-DNS Client Events/Operational",
    "iis-configuration": "Microsoft-IIS-Configuration/Operational",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "ntlm": "Microsoft-Windows-NTLM/Operational",
    "wmi": "Microsoft-Windows-WMI-Activity/Operational",
    "security-mitigations": ["Microsoft-Windows-Security-Mitigations/Kernel Mode",
                             "Microsoft-Windows-Security-Mitigations/User Mode"],
    "dns-server": "DNS Server",
    "applocker": ["Microsoft-Windows-AppLocker/MSI and Script", "Microsoft-Windows-AppLocker/EXE and DLL",
                  "Microsoft-Windows-AppLocker/Packaged app-Deployment",
                  "Microsoft-Windows-AppLocker/Packaged app-Execution"],
    "terminalservices-localsessionmanager": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "smbclient-security": "Microsoft-Windows-SmbClient/Security",
    "smbserver-connectivity": "Microsoft-Windows-SMBServer/Connectivity",
    "shell-core": "Microsoft-Windows-Shell-Core/Operational",
    "openssh": "OpenSSH/Operational",
    "lsa-server": "Microsoft-Windows-LSA/Operational",
    "ldap": "Microsoft-Windows-LDAP-Client/Debug",
    "driver-framework": "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    "diagnosis-scripted": "Microsoft-Windows-Diagnosis-Scripted/Operational",
    "certificateservicesclient-lifecycle-system":
        "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
    "capi2": "Microsoft-Windows-CAPI2/Operational",
    "appxpackaging-om": "Microsoft-Windows-AppxPackaging/Operational",
    "appmodel-runtime": "Microsoft-Windows-AppModel-Runtime/Admin",
    "printservice-admin": "Microsoft-Windows-PrintService/Admin",
    "printservice-operational": "Microsoft-Windows-PrintService/Operational",
}

# Sigma windows category -> Sysmon-derived sigma_category values
_WINDOWS_SYSMON_CATEGORIES = {
    "network_connection": "network_connection", "file_event": "file_event", "file_delete": "file_delete",
    "file_change": "file_change", "file_executable_detected": "file_executable_detected",
    "file_block_executable": "file_block_executable",
    "registry_event": ["registry_add", "registry_delete", "registry_set", "registry_rename"],
    "registry_add": "registry_add", "registry_delete": "registry_delete", "registry_set": "registry_set",
    "registry_rename": "registry_rename", "dns_query": "dns_query", "image_load": "image_load",
    "process_access": "process_access", "create_remote_thread": "create_remote_thread",
    "raw_access_thread": "raw_access_thread", "driver_load": "driver_load", "pipe_created": "pipe_created",
    "wmi_event": "wmi_event", "create_stream_hash": "create_stream_hash",
    "process_tampering": "process_tampering", "process_termination": "process_termination",
    "clipboard_capture": "clipboard_capture",
}
_POWERSHELL_CATEGORIES = ("ps_script", "ps_module", "ps_classic_start", "ps_classic_provider_start",
                          "ps_classic_script")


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
    # Windows Security log: structured and text-parsed events both keep the
    # Security-log field names (TargetUserName, IpAddress, LogonType...) in parsed_fields.
    LogSource(
        "windows_security", {"product": "windows", "service": "security"}, ("windows",),
        raw_record=True, export_aliases={"source_ip": "IpAddress", "user": "TargetUserName"},
        default_group_by="user",
    ),
    LogSource("windows_system", {"product": "windows", "service": "system"}, ("windows_system",),
              raw_record=True, default_group_by="hostname"),
    LogSource("windows_application", {"product": "windows", "service": "application"},
              ("windows_application",), raw_record=True, default_group_by="hostname"),
    LogSource("windows_sysmon", {"product": "windows", "service": "sysmon"}, ("sysmon",), raw_record=True,
              export_aliases={"user": "User"}, default_group_by="hostname",
              filters=(_eq("parsed_fields.os", "windows"),)),
    LogSource("windows_powershell", {"product": "windows", "service": "powershell"}, ("powershell",),
              raw_record=True, default_group_by="hostname",
              filters=(_eq("parsed_fields.Channel", "Microsoft-Windows-PowerShell/Operational"),)),
    LogSource("windows_powershell_classic", {"product": "windows", "service": "powershell-classic"},
              ("powershell",), raw_record=True, default_group_by="hostname",
              filters=(_eq("parsed_fields.Channel", "Windows PowerShell"),)),
    *(LogSource(f"windows_{svc}", {"product": "windows", "service": svc}, ("windows_event",),
                raw_record=True, default_group_by="hostname",
                filters=(_eq("parsed_fields.Channel", channel),))
      for svc, channel in WINDOWS_SERVICE_CHANNELS.items()),
    # Process creation comes from Sysmon EID 1 or Security 4688 (fields aliased by the parser)
    _category_source("process_creation", "process_creation", log_types=("sysmon", "windows")),
    *(_category_source(cat, sysmon_cat) for cat, sysmon_cat in _WINDOWS_SYSMON_CATEGORIES.items()),
    *(LogSource(f"windows_{cat}", {"product": "windows", "category": cat}, ("powershell",),
                raw_record=True, default_group_by="hostname",
                filters=(_eq("parsed_fields.sigma_category", cat),))
      for cat in _POWERSHELL_CATEGORIES),
    # Linux: auditd records, and process_creation from auditd execve or Sysmon for Linux
    LogSource("linux_auditd", {"product": "linux", "service": "auditd"}, ("auditd",), raw_record=True,
              default_group_by="hostname"),
    _category_source("process_creation", "process_creation", log_types=("sysmon", "auditd"),
                     os_name="linux", product="linux"),
    *(_category_source(cat, cat, os_name="linux", product="linux")
      for cat in ("network_connection", "file_event", "file_delete", "process_termination",
                  "raw_access_thread", "process_access", "pipe_created")),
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


def _same_leaf(a: dict, b: dict) -> bool:
    def norm(x):
        v = x.get("value")
        if isinstance(v, (list, tuple)):
            v = sorted(str(i).lower() for i in v)
            if len(v) == 1:
                v = v[0]
        elif v is not None:
            v = str(v).lower()
        op = x.get("op", "equals")
        if op == "in" and not isinstance(v, list):
            op = "equals"
        return (x.get("field"), op, v, bool(x.get("negate")))
    return norm(a) == norm(b)


def logsource_for(log_types: list[str], leaves: list[dict]) -> tuple[LogSource, list[int]]:
    """
    Pick the log source whose log types and extra filters match a rule's
    top-level AND leaves. Returns the source and the indexes of the leaves it
    accounts for, so the exporter can drop them from the detection.
    """
    wanted = set(log_types)
    best: Optional[LogSource] = None
    best_used: list[int] = []
    for cand in LOGSOURCES:
        if not cand.log_types or set(cand.log_types) != wanted:
            continue
        used: list[int] = []
        for flt in cand.filters:
            idx = next((i for i, leaf in enumerate(leaves) if i not in used and _same_leaf(leaf, flt)), None)
            if idx is None:
                break
            used.append(idx)
        else:
            if best is None or len(cand.filters) > len(best.filters):
                best, best_used = cand, used
    if best is not None:
        return best, best_used
    return logsource_for_log_types(log_types), []


def logsource_for_log_types(log_types: list[str]) -> LogSource:
    wanted = set(log_types)
    for cand in LOGSOURCES:
        if cand.log_types and set(cand.log_types) == wanted and not cand.filters:
            return cand
    for cand in LOGSOURCES:
        if cand.log_types and len(wanted) == 1 and wanted <= set(cand.log_types) and not cand.filters:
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
