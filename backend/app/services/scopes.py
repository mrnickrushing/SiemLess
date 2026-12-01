"""
API token scopes — the server-side guardrail for machine clients.

* ``full``   — same rights as the token's user (default, existing behaviour)
* ``agent``  — an AI triage agent: read events/alerts/enrichment, write draft
               triage summaries, *propose* containment. It can never approve
               or execute containment, change rules, manage users or tokens.
* ``ingest`` — log shippers (Kubernetes audit webhook, Fluent Bit…): POST
               /ingest/* only.
* ``enroll`` — handed to hosts to enrol the endpoint agent: POST /endpoints/enroll only.
* ``endpoint`` — one enrolled endpoint agent: its heartbeat, command queue,
               inventory, health, network reports and POST /ingest/lines.
* ``scim``   — an identity provider's provisioning connector (Okta, Entra
               ID): /scim/v2/Users and discovery endpoints only.
* ``readonly`` — the public demo login (and any viewer token): every GET
               except configuration that may hold credentials, plus a short
               list of side-effect-free POSTs. Nothing is created, changed,
               approved or deleted.

Enforcement happens in ``app.deps.get_current_user`` for every authenticated
route, so a new router is deny-by-default for scoped tokens until it is added
here deliberately.
"""
import re
from dataclasses import dataclass
from typing import Optional

SCOPES = ("full", "agent", "ingest", "readonly", "scim", "enroll", "endpoint")

_API = "/api/v1"

# (method, regex) pairs. Regexes are anchored to the full path.
_AGENT_ALLOW: tuple[tuple[str, re.Pattern], ...] = tuple(
    (m, re.compile(f"^{_API}{p}$"))
    for m, p in (
        ("GET", r"/auth/me"),
        ("GET", r"/events(/[0-9a-fA-F-]{36})?"),
        ("GET", r"/search"),
        ("GET", r"/search/query"),                 # pipe-query hunting (read-only)
        ("GET", r"/alerts(/[0-9a-fA-F-]{36})?"),
        ("GET", r"/stats/[\w-]+"),
        ("GET", r"/assets(/[\w.:-]+)?"),
        ("GET", r"/ueba/[\w/.:@-]+"),
        ("GET", r"/rules(/[0-9a-fA-F-]{36})?"),
        ("GET", r"/attack/coverage"),
        ("GET", r"/threat-intel/[\w/.:-]+"),
        ("POST", r"/threat-intel/check"),          # enrichment lookup, read-only
        ("GET", r"/cases(/[\w-]+)?(/timeline)?"),
        ("GET", r"/agent/alerts/[0-9a-fA-F-]{36}/context"),
        ("POST", r"/agent/triage"),
        ("GET", r"/agent/triage"),
        ("POST", r"/agent/actions"),               # propose only; status = pending_approval
        ("GET", r"/agent/actions(/[0-9a-fA-F-]{36})?"),
    )
)

_INGEST_ALLOW: tuple[tuple[str, re.Pattern], ...] = (
    ("POST", re.compile(f"^{_API}/ingest/[\\w-]+$")),
)

# enroll: a one-purpose token an admin hands to hosts so they can enrol an endpoint agent.
_ENROLL_ALLOW: tuple[tuple[str, re.Pattern], ...] = (
    ("POST", re.compile(f"^{_API}/endpoints/enroll$")),
)
# endpoint: one enrolled endpoint agent: its own heartbeat, commands, inventory, and log shipping.
_ENDPOINT_ALLOW: tuple[tuple[str, re.Pattern], ...] = (
    ("POST", re.compile(f"^{_API}/ingest/lines$")),
    ("POST", re.compile(f"^{_API}/endpoints/self/(heartbeat|inventory|computer|apps|network|network/(health|traffic|config))$")),
    ("POST", re.compile(f"^{_API}/endpoints/self/network/scans/[0-9a-fA-F-]{{36}}$")),
    ("GET", re.compile(f"^{_API}/endpoints/self/commands$")),
    ("POST", re.compile(f"^{_API}/endpoints/self/commands/[0-9a-fA-F-]{{36}}/result$")),
    ("POST", re.compile(f"^{_API}/endpoints/self/relay/[0-9a-f-]{{36}}/(send|end)$")),
    ("GET", re.compile(f"^{_API}/endpoints/self/relay/[0-9a-f-]{{36}}/recv$")),
)

# scim: an identity provider's provisioning connector. Users only.
_SCIM_ALLOW: tuple[tuple[str, re.Pattern], ...] = tuple(
    (m, re.compile(f"^{_API}/scim/v2/(Users(/[\\w-]+)?|ServiceProviderConfig|ResourceTypes|Schemas)$"))
    for m in ("GET", "POST", "PUT", "PATCH", "DELETE")
)


# readonly: GET is allowed everywhere except these (connector / SSO / feed /
# integration configuration, user and token administration).
_READONLY_DENY_GET: tuple[re.Pattern, ...] = tuple(
    re.compile(f"^{_API}{p}(/.*)?$")
    for p in (r"/admin", r"/auth/oidc/configs", r"/connectors", r"/integrations", r"/threat-feeds", r"/retention", r"/remote")
)
# readonly: the only POSTs allowed — none of them stores or changes anything,
# except /demo/replay, which only replays the scripted demo (rate-limited), and
# /ai/copilot/chat, which stores the caller's own conversation (budget-limited).
_READONLY_ALLOW_POST: tuple[re.Pattern, ...] = tuple(
    re.compile(f"^{_API}{p}$")
    for p in (r"/auth/logout", r"/rules/[0-9a-fA-F-]{36}/run-tests", r"/demo/replay",
              # playbook simulation / validation render plans and never touch anything
              r"/playbooks/[0-9a-fA-F-]{36}/simulate", r"/playbooks/validate",
              r"/search/query",   # pipe-query hunting reads only
              r"/ai/copilot/chat")  # copilot: read-only tools, budget-limited
)


@dataclass
class Principal:
    username: str
    scope: str = "full"
    token_id: Optional[str] = None

    @property
    def is_human(self) -> bool:
        return self.scope == "full" and not self.username.startswith("agent:")


def scope_allows(scope: str, method: str, path: str) -> bool:
    if scope == "full":
        return True
    if scope == "readonly":
        method = method.upper()
        path = path.rstrip("/") or "/"
        if method in ("GET", "HEAD", "OPTIONS"):
            return not any(rx.match(path) for rx in _READONLY_DENY_GET)
        if method == "POST":
            return any(rx.match(path) for rx in _READONLY_ALLOW_POST)
        return False
    rules = {"agent": _AGENT_ALLOW, "ingest": _INGEST_ALLOW, "scim": _SCIM_ALLOW, "enroll": _ENROLL_ALLOW,
             "endpoint": _ENDPOINT_ALLOW}.get(scope, ())
    method = method.upper()
    if method == "HEAD":
        method = "GET"
    path = path.rstrip("/") or "/"
    return any(m == method and rx.match(path) for m, rx in rules)
