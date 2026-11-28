"""
Attack-scenario definitions for the demo (and for replaying attacks against
any SiemLess over its API).

A scenario is a YAML file in ``backend/demo/scenarios``::

    id: cloud-account-takeover
    name: Cloud account takeover
    description: ...
    expects: [okta-password-spray, identity-impossible-travel, ...]  # rule ids that must fire
    vars:
      attacker_ip: {choice: [192.0.2.66, 198.51.100.77]}
      persona:
        choice:
          - {email: jane.doe@example.com, iam: jane.doe}
    steps:
      - title: Victim signs in from New York as usual
        at: -1800                    # event time = moment of emission + at (seconds)
        sample: okta/session_start.json
        patch: {actor.alternateId: "{{persona.email}}"}
      - title: Password spray
        sample: okta/session_start.json
        repeat: 6                    # instances end at the emission moment
        every: 15                    # seconds between instances
        patch: {actor.alternateId: "user{{i}}@example.com", outcome.result: FAILURE}
      - title: Accepted SSH key
        raw: "{{ts:syslog}} bastion sshd[811]: Accepted publickey for ops from 10.0.4.12 port 52{{i}}2 ssh2"
    after:                           # demo-only follow-ups (see runner.py)
      - {action: open_case, rule: identity-impossible-travel}

Event sources reuse the detection-test vocabulary (``sample`` + ``patch``,
``json``, ``raw``) and the same vendor samples in ``detections/samples``.
Strings may contain ``{{var}}``, ``{{var.key}}``, ``{{i}}``, ``{{ts}}``
(ISO-8601), ``{{ts:syslog}}`` and ``{{ts:clf}}`` (Apache log format).
"""
from __future__ import annotations

import os
import random
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional, Union

import yaml

from app.services.detection.harness import _apply_patch, load_sample

DEFAULT_SCENARIO_DIR = Path(__file__).resolve().parents[3] / "demo" / "scenarios"

_VAR_RE = re.compile(r"\{\{\s*([\w.:]+)\s*\}\}")

# Vendor timestamp fields that are rewritten to the planned event time so the
# stored raw record, the parsed fields and the event timestamp all agree.
_TIME_FIELDS = ("eventTime", "published", "createdDateTime", "requestReceivedTimestamp",
                "stageTimestamp", "time", "timestamp", "@timestamp")


def scenario_dir() -> Path:
    return Path(os.environ.get("DEMO_SCENARIO_DIR") or DEFAULT_SCENARIO_DIR)


@dataclass
class PlannedEvent:
    step: int
    title: str
    pause: float                  # real seconds to wait before emitting this step
    timestamp: datetime
    record: Union[dict, str]      # structured record, or a raw log line
    log_source: str


@dataclass
class Scenario:
    id: str
    name: str
    description: str
    steps: list[dict]
    vars: dict = field(default_factory=dict)
    expects: list[str] = field(default_factory=list)
    after: list[dict] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)
    kind: str = "attack"          # attack | background

    @property
    def step_titles(self) -> list[str]:
        return [s.get("title", f"step {i + 1}") for i, s in enumerate(self.steps)]


def load_scenarios(base: Optional[Path] = None) -> dict[str, Scenario]:
    base = base or scenario_dir()
    out: dict[str, Scenario] = {}
    for path in sorted(base.glob("*.y*ml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        sc = Scenario(
            id=data["id"], name=data.get("name", data["id"]), description=data.get("description", ""),
            steps=list(data.get("steps") or []), vars=dict(data.get("vars") or {}),
            expects=list(data.get("expects") or []), after=list(data.get("after") or []),
            attack=list(data.get("attack") or []), kind=data.get("kind", "attack"),
        )
        if sc.id in out:
            raise ValueError(f"duplicate scenario id {sc.id!r} in {path.name}")
        for i, step in enumerate(sc.steps):
            if not any(k in step for k in ("sample", "json", "raw")):
                raise ValueError(f"{path.name}: step {i + 1} needs sample, json or raw")
        out[sc.id] = sc
    return out


def resolve_vars(spec: dict, rng: Optional[random.Random] = None) -> dict:
    """Pick one value for every ``{choice: [...]}`` var (resolved once per run)."""
    rng = rng or random.Random()
    out: dict[str, Any] = {}
    for name, value in (spec or {}).items():
        if isinstance(value, dict) and "choice" in value:
            out[name] = rng.choice(value["choice"])
        else:
            out[name] = value
    return out


def _lookup(name: str, variables: dict, ts: datetime, i: int) -> Optional[str]:
    if name == "i":
        return str(i)
    if name == "ts":
        return ts.isoformat().replace("+00:00", "Z")
    if name == "ts:syslog":
        return f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S}"  # RFC 3164 pads the day with a space
    if name == "ts:clf":
        return ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    node: Any = variables
    for part in name.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return str(node)


def render(value: Any, variables: dict, ts: datetime, i: int = 0) -> Any:
    if isinstance(value, str):
        # A value that is exactly one placeholder keeps the variable's type
        whole = _VAR_RE.fullmatch(value.strip())
        if whole and whole.group(1) not in ("i", "ts", "ts:syslog", "ts:clf"):
            node: Any = variables
            for part in whole.group(1).split("."):
                node = node.get(part) if isinstance(node, dict) else None
            if node is not None:
                return node
        return _VAR_RE.sub(lambda m: _lookup(m.group(1), variables, ts, i) or m.group(0), value)
    if isinstance(value, dict):
        return {render(k, variables, ts, i): render(v, variables, ts, i) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, variables, ts, i) for v in value]
    return value


def _stamp(record: dict, ts: datetime) -> dict:
    iso = ts.isoformat().replace("+00:00", "Z")
    for key in _TIME_FIELDS:
        if key in record and isinstance(record[key], str):
            record[key] = iso
    props = record.get("properties")
    if isinstance(props, dict) and "createdDateTime" in props:
        props["createdDateTime"] = iso
    return record


def plan(
    scenario: Scenario,
    now: Optional[datetime] = None,
    variables: Optional[dict] = None,
    pause: float = 0.0,
) -> list[PlannedEvent]:
    """
    Expand a scenario into concrete records with timestamps relative to
    ``now`` (the start of the run). ``pause`` is the default real-time gap
    between steps when replaying live; each step can override it.
    """
    now = now or datetime.now(timezone.utc)
    variables = variables if variables is not None else resolve_vars(scenario.vars)
    events: list[PlannedEvent] = []
    elapsed = 0.0
    for idx, step in enumerate(scenario.steps):
        step_pause = float(step.get("pause", pause if idx else 0.0))
        elapsed += step_pause
        emit_at = now + timedelta(seconds=elapsed)
        repeat = int(step.get("repeat", 1))
        every = float(step.get("every", 1))
        at = float(step.get("at", 0))
        log_source = step.get("log_source") or "demo"
        for i in range(repeat):
            ts = emit_at + timedelta(seconds=at - (repeat - 1 - i) * every)
            if "raw" in step:
                record: Union[dict, str] = render(str(step["raw"]), variables, ts, i)
            else:
                base = load_sample(step["sample"]) if "sample" in step else step["json"]
                patch = render(step.get("patch") or {}, variables, ts, i)
                record = _stamp(_apply_patch(base, patch), ts)
                record = render(record, variables, ts, i)
            events.append(PlannedEvent(
                step=idx, title=render(step.get("title", f"step {idx + 1}"), variables, ts, i),
                pause=step_pause if i == 0 else 0.0, timestamp=ts,
                record=record, log_source=log_source,
            ))
    return events
