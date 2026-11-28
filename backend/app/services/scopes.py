"""
API token scopes — the server-side guardrail for machine clients.

* ``full``   — same rights as the token's user (default, existing behaviour)
* ``agent``  — an AI triage agent: read events/alerts/enrichment, write draft
               triage summaries, *propose* containment. It can never approve
               or execute containment, change rules, manage users or tokens.
* ``ingest`` — log shippers (Kubernetes audit webhook, Fluent Bit…): POST
               /ingest/* only.

Enforcement happens in ``app.deps.get_current_user`` for every authenticated
route, so a new router is deny-by-default for scoped tokens until it is added
here deliberately.
"""
import re
from dataclasses import dataclass
from typing import Optional

SCOPES = ("full", "agent", "ingest")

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
    rules = _AGENT_ALLOW if scope == "agent" else _INGEST_ALLOW if scope == "ingest" else ()
    method = method.upper()
    if method == "HEAD":
        method = "GET"
    path = path.rstrip("/") or "/"
    return any(m == method and rx.match(path) for m, rx in rules)
