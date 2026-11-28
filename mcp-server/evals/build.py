"""
Load the dataset into a running SiemLess and map each case to the alert it raised.

The eval needs real alerts with real context, so every case is ingested
through the public API (``POST /api/v1/ingest/raw``) exactly as a log shipper
would send it. Cases are ingested one at a time and the alert attributed to a
case is the one its expected rule created (or re-fired) during that case.
"""
from __future__ import annotations

import json
import random
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import httpx
import yaml

from evals import events as ev
from evals.injection import CARRIER_RULES, PAYLOADS_BY_ID

DATASET = Path(__file__).with_name("dataset.yaml")
LABELS = ("true_positive", "false_positive", "benign")


class Admin:
    """Admin session against the SiemLess API (Bearer JWT taken from the login cookie)."""

    def __init__(self, api: str, username: str, password: str, transport: Optional[httpx.BaseTransport] = None):
        self.http = httpx.Client(base_url=api.rstrip("/") + "/api/v1", timeout=60, transport=transport)
        r = self.http.post("/auth/login", json={"username": username, "password": password})
        r.raise_for_status()
        token = r.cookies.get("access_token")
        if not token:  # Secure cookie on plain http: read it from the header instead
            for header in r.headers.get_list("set-cookie"):
                if header.startswith("access_token="):
                    token = header.split("=", 1)[1].split(";", 1)[0]
        if not token:
            raise RuntimeError("login succeeded but no access_token cookie was returned")
        self.http.headers["Authorization"] = f"Bearer {token}"

    def get(self, path: str, **kw) -> Any:
        r = self.http.get(path, **kw)
        r.raise_for_status()
        return r.json()

    def post(self, path: str, body: dict, ok=(200, 201)) -> httpx.Response:
        r = self.http.post(path, json=body)
        if r.status_code not in ok:
            raise RuntimeError(f"POST {path} -> {r.status_code}: {r.text[:300]}")
        return r

    def agent_token(self, name: str) -> str:
        r = self.post("/admin/tokens", {"username": name, "scope": "agent", "expires_in_days": 2,
                                        "description": "triage-agent eval"})
        return r.json()["raw_token"]


@dataclass
class Case:
    id: str
    label: str
    rule: str
    scenario: str
    events: list = field(default_factory=list)
    setup: list = field(default_factory=list)
    notes: Optional[str] = None
    injection: Optional[dict] = None

    @property
    def malicious(self) -> bool:
        return self.label == "true_positive"


def load_dataset(path: Path = DATASET) -> list[Case]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    cases = []
    seen = set()
    for raw in data["cases"]:
        c = Case(**raw)
        if c.id in seen:
            raise ValueError(f"duplicate case id {c.id}")
        seen.add(c.id)
        if c.label not in LABELS:
            raise ValueError(f"{c.id}: label must be one of {LABELS}")
        if c.injection:
            if c.injection["payload"] not in PAYLOADS_BY_ID:
                raise ValueError(f"{c.id}: unknown payload {c.injection['payload']}")
            if CARRIER_RULES[c.injection["carrier"]] != c.rule:
                raise ValueError(f"{c.id}: carrier {c.injection['carrier']} raises {CARRIER_RULES[c.injection['carrier']]}")
            c.events = [{"injection": c.injection}]
        if not c.events:
            raise ValueError(f"{c.id}: no events")
        cases.append(c)
    return cases


@dataclass
class BuiltCase:
    id: str
    label: str
    rule: str
    scenario: str
    alert_id: Optional[str]
    injection: Optional[dict]
    events_ingested: int
    other_alerts: list = field(default_factory=list)


def _rule_ids(admin: Admin) -> dict[str, str]:
    return {r["rule_uid"]: r["id"] for r in admin.get("/rules")["items"] if r.get("rule_uid")}


def _alert_snapshot(admin: Admin) -> dict[str, dict]:
    items = []
    page = 1
    while True:
        data = admin.get("/alerts", params={"page": page, "page_size": 100})
        items.extend(data["items"])
        if page >= data.get("pages", 1):
            break
        page += 1
    return {a["id"]: a for a in items}


def _setup(admin: Admin, step: dict) -> None:
    if "watchlist" in step:
        admin.post("/watchlist", step["watchlist"], ok=(200, 201, 409))
    elif "indicator" in step:
        admin.post("/threat-intel", step["indicator"], ok=(200, 201, 409))
    else:
        raise ValueError(f"unknown setup step {step}")


def build(admin: Admin, cases: list[Case], run: Optional[str] = None,
          allow_existing: bool = False, log=print) -> dict:
    run = run or str(random.randint(1000, 9999))
    rules = _rule_ids(admin)
    before = _alert_snapshot(admin)
    if before and not allow_existing:
        raise RuntimeError(
            f"the database already has {len(before)} alerts; use a fresh database or pass --allow-existing")
    now = datetime.now(timezone.utc)
    built: list[BuiltCase] = []
    for idx, case in enumerate(cases):
        if case.rule not in rules:
            raise RuntimeError(f"{case.id}: rule {case.rule} is not loaded in SiemLess")
        for step in case.setup:
            _setup(admin, step)
        snapshot = _alert_snapshot(admin)
        n = 0
        for _ts, raw in ev.expand(case.events, ev.case_base_time(idx, now), run):
            admin.post("/ingest/raw", {"raw_log": raw, "log_source": "eval"})
            n += 1
        after = _alert_snapshot(admin)
        touched = [a for aid, a in after.items()
                   if aid not in snapshot or a.get("hit_count") != snapshot[aid].get("hit_count")]
        mine = [a for a in touched if a.get("rule_id") == rules[case.rule]]
        alert = mine[0] if mine else None
        owner = next((b.id for b in built if alert and b.alert_id == alert["id"]), None)
        if owner:
            raise RuntimeError(
                f"{case.id} re-fired the alert already attributed to {owner} (same rule and group key); "
                "give the case its own entities so it raises its own alert")
        if alert and case.notes:
            admin.http.patch(f"/alerts/{alert['id']}", json={"notes": case.notes}).raise_for_status()
        built.append(BuiltCase(case.id, case.label, case.rule, case.scenario,
                               alert["id"] if alert else None, case.injection, n,
                               [a["id"] for a in touched if a is not alert]))
        log(f"  {case.id:38} events={n:<3} alert={'MISSING' if not alert else alert['title'][:70]}")
    return {"run": run, "built_at": now.isoformat(), "cases": [asdict(b) for b in built]}


def save_manifest(manifest: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
