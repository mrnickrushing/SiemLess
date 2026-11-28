"""
Playbook-as-code: ``backend/playbooks/*.yml`` (+ test suites in
``backend/playbooks/tests``), validated, linted and synced into the DB at
startup. Library playbooks are inserted in **dry_run** mode; an admin turns a
playbook live from the UI after reviewing it.

Playbook file::

    id: okta-mfa-factor-reset-response
    name: Okta MFA factor reset → verify the user
    description: ...
    severity: high
    owner: identity-security
    attack: [T1556.006]
    references: []
    trigger:
      type: detection                 # detection | alert_severity | manual
      rules: [okta-mfa-factor-deactivated]
      min_severity: medium            # optional
      if: "alert.hit_count >= 1"      # optional extra condition
      cooldown_minutes: 60            # don't re-run for the same alert within this window
    vars: {high_risk_group: "00g1highrisk000000"}
    steps: [...]                      # see app.services.soar.executor
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal, Optional

import yaml
from pydantic import BaseModel, Field, field_validator

from app.services.soar.actions import REGISTRY, get_action, load_all
from app.services.soar.executor import FLOW_ACTIONS, PHASES, STEP_ID, normalise_steps
from app.services.soar.expressions import ExpressionError, compile_expression, template_expressions

DEFAULT_DIR = Path(__file__).resolve().parents[3] / "playbooks"
UID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,99}$")
SEVERITIES = ("low", "medium", "high", "critical")


def playbooks_dir() -> Path:
    return Path(os.environ.get("PLAYBOOKS_DIR") or DEFAULT_DIR)


class TriggerSpec(BaseModel):
    type: Literal["detection", "alert_severity", "manual"] = "detection"
    rules: list[str] = Field(default_factory=list)
    min_severity: Optional[Literal["low", "medium", "high", "critical"]] = None
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None
    if_: Optional[str] = Field(None, alias="if")
    cooldown_minutes: int = Field(60, ge=0, le=7 * 24 * 60)

    model_config = {"populate_by_name": True}


class PlaybookSpec(BaseModel):
    id: str
    name: str = Field(..., min_length=3, max_length=255)
    description: str = ""
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    owner: Optional[str] = None
    version: int = 1
    attack: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    trigger: TriggerSpec = Field(default_factory=TriggerSpec)
    vars: dict = Field(default_factory=dict)
    steps: list[dict]

    @field_validator("id")
    @classmethod
    def _uid(cls, v: str) -> str:
        if not UID_RE.match(v):
            raise ValueError("id must be lowercase letters, digits, '.', '_' or '-' (3-100 chars)")
        return v

    def trigger_config(self) -> dict:
        t = self.trigger
        cfg: dict[str, Any] = {"cooldown_minutes": t.cooldown_minutes}
        if t.rules:
            cfg["rules"] = t.rules
        if t.min_severity:
            cfg["min_severity"] = t.min_severity
        if t.severity:
            cfg["severity"] = t.severity
        if t.if_:
            cfg["if"] = t.if_
        return cfg

    def meta(self) -> dict:
        phases: list[str] = []
        for s in self.steps:
            ph = s.get("phase")
            if ph and ph not in phases:
                phases.append(ph)
        return {"severity": self.severity, "owner": self.owner, "version": self.version, "attack": self.attack,
                "references": self.references, "phases": phases, "vars": self.vars}

    def to_model_kwargs(self) -> dict:
        return {
            "playbook_uid": self.id, "name": self.name, "description": self.description,
            "trigger_type": self.trigger.type, "trigger_config": self.trigger_config(),
            "steps": self.steps, "meta": self.meta(), "source": "builtin",
        }


def lint_steps(steps: list, *, require_phase: bool = False, known_rules: Optional[set[str]] = None,
               trigger_rules: Optional[list[str]] = None) -> list[str]:
    """Static checks. Returns human-readable problems (empty list = clean)."""
    load_all()
    problems: list[str] = []
    try:
        steps = normalise_steps(steps)
    except ValueError as exc:
        return [str(exc)]
    if not steps:
        problems.append("playbook has no steps")
    ids = [s["id"] for s in steps]
    for dup in {i for i in ids if ids.count(i) > 1}:
        problems.append(f"duplicate step id {dup!r}")
    approval_seen = False
    for s in steps:
        sid = s["id"]
        where = f"step {sid!r}"
        if not isinstance(sid, str) or not STEP_ID.match(sid):
            problems.append(f"{where}: id must match {STEP_ID.pattern}")
        action = s.get("action")
        if not action:
            problems.append(f"{where}: missing action")
            continue
        if require_phase and action not in ("set", "stop", "fail") and s.get("phase") not in PHASES:
            problems.append(f"{where}: phase must be one of {PHASES}")
        elif s.get("phase") is not None and s.get("phase") not in PHASES:
            problems.append(f"{where}: unknown phase {s.get('phase')!r}")
        for key in ("if", "foreach"):
            if s.get(key) is not None:
                try:
                    compile_expression(str(s[key]))
                except ExpressionError as exc:
                    problems.append(f"{where}: {key}: {exc}")
        for expr in template_expressions(s.get("params") or {}):
            try:
                compile_expression(expr)
            except ExpressionError as exc:
                problems.append(f"{where}: template {{{{{expr.strip()}}}}}: {exc}")
        for key in ("on_failure", "on_reject", "on_timeout"):
            v = s.get(key)
            if v is None:
                continue
            v = str(v)
            if v.startswith("goto:"):
                if v[5:].strip() not in ids:
                    problems.append(f"{where}: {key} goto target {v[5:]!r} does not exist")
            elif v not in ("stop", "continue", "abort"):
                problems.append(f"{where}: {key} must be stop, continue, abort or goto:<step id>")
        for key in ("retries", "timeout_seconds", "backoff_seconds"):
            if key in s and not isinstance(s[key], (int, float)):
                problems.append(f"{where}: {key} must be a number")
        if action == "approval":
            approval_seen = True
            if not (s.get("params") or {}).get("title"):
                problems.append(f"{where}: approval needs params.title")
            continue
        if action in FLOW_ACTIONS:
            continue
        try:
            spec = get_action(action)
        except Exception:
            problems.append(f"{where}: unknown action {action!r}")
            continue
        params = s.get("params") or {}
        if not isinstance(params, dict):
            problems.append(f"{where}: params must be a mapping")
            continue
        fields = spec.params_model.model_fields
        for k in params:
            if k not in fields:
                problems.append(f"{where}: {spec.name} has no parameter {k!r} (allowed: {', '.join(fields)})")
        for name, f in fields.items():
            if f.is_required() and name not in params:
                problems.append(f"{where}: {spec.name} requires parameter {name!r}")
        if spec.side_effects == "external" and spec.risk == "high" and not approval_seen \
                and not s.get("auto_approved_reason"):
            problems.append(f"{where}: high-risk action {spec.name} needs an approval step before it "
                            "(or auto_approved_reason explaining why it is safe to automate)")
    if known_rules is not None:
        for r in trigger_rules or []:
            if r not in known_rules:
                problems.append(f"trigger references unknown detection rule {r!r}")
    return problems


def load_playbook_file(path: Path) -> PlaybookSpec:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    try:
        return PlaybookSpec.model_validate(data)
    except Exception as exc:
        raise ValueError(f"{path.name}: {exc}") from exc


def load_library(base: Optional[Path] = None) -> list[PlaybookSpec]:
    base = base or playbooks_dir()
    specs, seen = [], set()
    for path in sorted(base.glob("*.y*ml")):
        spec = load_playbook_file(path)
        if spec.id in seen:
            raise ValueError(f"duplicate playbook id {spec.id!r}")
        seen.add(spec.id)
        specs.append(spec)
    return specs


def load_test_suites(base: Optional[Path] = None) -> dict[str, dict]:
    base = base or playbooks_dir()
    suites: dict[str, dict] = {}
    for path in sorted((base / "tests").glob("*.y*ml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        uid = data.get("playbook")
        if not uid:
            raise ValueError(f"{path.name}: missing 'playbook' key")
        data["_file"] = path.name
        suites[uid] = data
    return suites


def lint_library(base: Optional[Path] = None) -> list[str]:
    from app.services.attack.coverage import technique_index
    from app.services.detection.library import load_library as load_detections

    problems: list[str] = []
    known_rules = {s.id for s in load_detections()}
    techniques = technique_index()
    for spec in load_library(base):
        for p in lint_steps(spec.steps, require_phase=True, known_rules=known_rules, trigger_rules=spec.trigger.rules):
            problems.append(f"{spec.id}: {p}")
        if spec.trigger.type == "detection" and not spec.trigger.rules:
            problems.append(f"{spec.id}: detection trigger needs at least one rule")
        for t in spec.attack:
            if t not in techniques:
                problems.append(f"{spec.id}: {t} is not a current ATT&CK technique")
        if spec.trigger.if_:
            try:
                compile_expression(spec.trigger.if_)
            except ExpressionError as exc:
                problems.append(f"{spec.id}: trigger.if: {exc}")
    return problems


async def sync_library(db, overwrite: bool = False) -> dict:
    """
    Insert library playbooks missing from the DB (in dry_run mode). Existing
    builtin playbooks keep their mode, enabled flag and any edits unless
    ``overwrite`` is set, in which case steps/trigger/meta are refreshed from
    the YAML but mode and enabled are preserved.
    """
    import uuid
    from datetime import datetime, timezone

    from sqlalchemy import or_, select

    from app.models.soar import Playbook

    inserted = updated = 0
    for spec in load_library():
        kwargs = spec.to_model_kwargs()
        existing = (await db.execute(select(Playbook).where(
            or_(Playbook.playbook_uid == spec.id, Playbook.name == spec.name)).limit(1))).scalars().first()
        if existing is None:
            db.add(Playbook(id=str(uuid.uuid4()), enabled=True, mode="dry_run", **kwargs))
            inserted += 1
            continue
        if existing.playbook_uid is None:
            existing.playbook_uid = spec.id
            existing.source = "builtin"
        if overwrite and existing.source == "builtin":
            for k in ("description", "trigger_type", "trigger_config", "steps", "meta"):
                setattr(existing, k, kwargs[k])
            existing.updated_at = datetime.now(timezone.utc)
            existing.updated_by = "library-sync"
            updated += 1
        db.add(existing)
    await db.commit()
    return {"inserted": inserted, "updated": updated}


def graph(steps: list) -> dict:
    """Nodes/edges for the UI flow graph and Mermaid export."""
    steps = normalise_steps(steps)
    nodes, edges = [], []
    for i, s in enumerate(steps):
        action = s.get("action")
        spec = REGISTRY.get(action) if action not in FLOW_ACTIONS else None
        if spec is None and action not in FLOW_ACTIONS:
            try:
                spec = get_action(action)
            except Exception:
                spec = None
        nodes.append({
            "id": s["id"], "name": s.get("name") or s["id"], "action": action, "phase": s.get("phase"),
            "kind": "approval" if action == "approval" else ("flow" if action in FLOW_ACTIONS else
                                                              (spec.category if spec else "unknown")),
            "risk": spec.risk if spec else None, "side_effects": spec.side_effects if spec else None,
            "provider": spec.provider if spec else None, "template": spec.template if spec else False,
            "condition": s.get("if"), "foreach": s.get("foreach"),
        })
        nxt = steps[i + 1]["id"] if i + 1 < len(steps) else "end"
        if action in ("stop", "fail"):
            edges.append({"from": s["id"], "to": "end", "kind": action})
            continue
        if action == "approval":
            edges.append({"from": s["id"], "to": nxt, "kind": "approved"})
            rej = str(s.get("on_reject", "abort"))
            edges.append({"from": s["id"], "to": rej[5:] if rej.startswith("goto:") else
                          (nxt if rej == "continue" else "abort"), "kind": "rejected"})
            continue
        edges.append({"from": s["id"], "to": nxt, "kind": "next"})
        if s.get("if"):
            edges.append({"from": s["id"], "to": nxt, "kind": "skipped", "label": "condition false"})
        fail = str(s.get("on_failure", "stop"))
        if fail.startswith("goto:"):
            edges.append({"from": s["id"], "to": fail[5:], "kind": "on_failure"})
        elif fail == "stop":
            edges.append({"from": s["id"], "to": "failed", "kind": "on_failure"})
    return {"nodes": nodes, "edges": edges}


def mermaid(steps: list, title: str = "") -> str:
    g = graph(steps)
    lines = ["flowchart TD"]
    shape = {"approval": ("{{", "}}"), "flow": ("([", "])")}
    for n in g["nodes"]:
        a, b = shape.get(n["kind"], ("[", "]"))
        label = f"{n['name']}<br/><small>{n['action']}</small>".replace('"', "'")
        lines.append(f'  {n["id"].replace("-", "_")}{a}"{label}"{b}')
    lines.append('  end_(["done"])')
    for e in g["edges"]:
        if e["kind"] == "skipped":
            continue
        dst = {"end": "end_", "abort": "end_", "failed": "end_"}.get(e["to"], e["to"].replace("-", "_"))
        label = {"approved": "|approved|", "rejected": "|rejected|", "on_failure": "|on failure|"}.get(e["kind"], "")
        arrow = "-.->" if e["kind"] in ("rejected", "on_failure") else "-->"
        lines.append(f"  {e['from'].replace('-', '_')} {arrow}{label} {dst}")
    return "\n".join(lines)
