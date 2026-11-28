"""
MITRE ATT&CK coverage: which Enterprise techniques the enabled rules detect,
which are only covered by disabled rules, and which are gaps.

Counting convention (the one ATT&CK Navigator users expect):

* coverage % is computed over **top-level techniques**; a technique counts as
  covered when an enabled rule maps to it or to any of its sub-techniques
  (``partial`` when only sub-techniques are covered);
* sub-techniques are listed under their parent with their own status.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Optional

CATALOG_PATH = Path(__file__).with_name("enterprise_attack.json")

# ATT&CK platforms grouped the way SiemLess's log sources line up with them.
PLATFORM_GROUPS = {
    "all": None,
    "cloud_identity": {"IaaS", "SaaS", "Identity Provider", "Office Suite", "Containers"},
    "endpoint": {"Windows", "Linux", "macOS", "ESXi"},
    "network": {"Network Devices"},
}


@lru_cache(maxsize=1)
def load_catalog() -> dict:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def technique_index() -> dict[str, dict]:
    return {t["id"]: t for t in load_catalog()["techniques"]}


def current_technique_id(tid: str) -> str:
    """Follow ATT&CK revocations (e.g. T1562.008 → T1685.002)."""
    revoked = load_catalog().get("revoked") or {}
    tid = tid.strip().upper()
    seen = set()
    while tid in revoked and tid not in seen:
        seen.add(tid)
        tid = revoked[tid]
    return tid


def _rule_techniques(rule: dict) -> list[str]:
    raw = [str(t) for t in (rule.get("mitre_techniques") or []) if t]
    primary = rule.get("mitre_technique")
    if primary and primary not in raw:
        raw.insert(0, primary)
    out: list[str] = []
    for t in raw:
        cur = current_technique_id(t)
        if cur not in out:
            out.append(cur)
    return out


def compute_coverage(
    rules: Iterable[dict],
    alert_counts: Optional[dict[str, int]] = None,
    platforms: Optional[set[str]] = None,
) -> dict:
    """
    ``rules`` are dicts with: name, rule_uid/id, enabled, mitre_technique(s),
    optional ``tested`` (bool) and ``source``.  ``alert_counts`` maps
    technique id → recent alert count.
    """
    catalog = load_catalog()
    index = technique_index()
    alert_counts = {k.upper(): v for k, v in (alert_counts or {}).items()}

    rules_by_tech: dict[str, list[dict]] = {}
    unknown: dict[str, list[str]] = {}
    mapped_rules = 0
    for rule in rules:
        techs = _rule_techniques(rule)
        if techs:
            mapped_rules += 1
        info = {
            "id": str(rule.get("id") or rule.get("rule_uid")),
            "rule_uid": rule.get("rule_uid"),
            "name": rule.get("name"),
            "enabled": bool(rule.get("enabled", True)),
            "severity": rule.get("severity"),
            "source": rule.get("source"),
            "tested": rule.get("tested"),
        }
        for t in techs:
            if t not in index:
                unknown.setdefault(t, []).append(rule.get("name"))
                continue
            rules_by_tech.setdefault(t, []).append(info)

    def in_scope(t: dict) -> bool:
        return not platforms or bool(platforms & set(t.get("platforms") or []))

    subs_by_parent: dict[str, list[dict]] = {}
    for t in catalog["techniques"]:
        if t.get("parent") and in_scope(t):
            subs_by_parent.setdefault(t["parent"], []).append(t)

    def status_of(tid: str, sub_statuses: list[str] = ()) -> str:
        own = rules_by_tech.get(tid, [])
        if any(r["enabled"] for r in own):
            return "covered"
        if "covered" in sub_statuses:
            return "partial"
        if own or "disabled" in sub_statuses:
            return "disabled"
        return "gap"

    tactics_out = []
    top_level_status: dict[str, str] = {}
    for tactic in catalog["tactics"]:
        techs_out = []
        for t in catalog["techniques"]:
            if t.get("parent") or tactic["shortname"] not in t["tactics"] or not in_scope(t):
                continue
            subs = []
            for s in sorted(subs_by_parent.get(t["id"], []), key=lambda x: x["id"]):
                s_status = status_of(s["id"])
                subs.append({
                    "id": s["id"], "name": s["name"], "status": s_status,
                    "rules": rules_by_tech.get(s["id"], []),
                    "alerts": alert_counts.get(s["id"], 0),
                })
            status = status_of(t["id"], [s["status"] for s in subs])
            top_level_status[t["id"]] = status
            alerts = alert_counts.get(t["id"], 0) + sum(s["alerts"] for s in subs)
            techs_out.append({
                "id": t["id"], "name": t["name"], "status": status, "url": t.get("url"),
                "platforms": t.get("platforms"),
                "rules": rules_by_tech.get(t["id"], []),
                "rule_count": len(rules_by_tech.get(t["id"], [])) + sum(len(s["rules"]) for s in subs),
                "alerts": alerts,
                "subtechniques": subs,
            })
        covered = sum(1 for t in techs_out if t["status"] in ("covered", "partial"))
        tactics_out.append({
            "id": tactic["id"], "name": tactic["name"], "shortname": tactic["shortname"],
            "total": len(techs_out), "covered": covered,
            "coverage_pct": round(100.0 * covered / len(techs_out), 1) if techs_out else 0.0,
            "techniques": techs_out,
        })

    total = len(top_level_status)
    covered_total = sum(1 for s in top_level_status.values() if s in ("covered", "partial"))
    by_status: dict[str, int] = {}
    for s in top_level_status.values():
        by_status[s] = by_status.get(s, 0) + 1
    return {
        "attack_version": catalog.get("attack_version"),
        "attribution": catalog.get("attribution"),
        "platforms": sorted(platforms) if platforms else None,
        "summary": {
            "total_techniques": total,
            "covered_techniques": covered_total,
            "coverage_pct": round(100.0 * covered_total / total, 1) if total else 0.0,
            "by_status": by_status,
            "rules_mapped": mapped_rules,
            "techniques_with_alerts": sum(1 for v in alert_counts.values() if v),
        },
        "tactics": tactics_out,
        "unknown_techniques": unknown,
    }


def navigator_layer(rules: Iterable[dict], name: str = "SiemLess detection coverage",
                    alert_counts: Optional[dict[str, int]] = None) -> dict:
    """ATT&CK Navigator layer (format 4.5) scoring techniques by enabled rule count."""
    catalog = load_catalog()
    index = technique_index()
    per_tech: dict[str, list[dict]] = {}
    for rule in rules:
        for t in _rule_techniques(rule):
            if t in index:
                per_tech.setdefault(t, []).append(rule)
    techniques: list[dict[str, Any]] = []
    max_score = 1
    for tid, rs in sorted(per_tech.items()):
        enabled = [r for r in rs if r.get("enabled", True)]
        score = len(enabled)
        max_score = max(max_score, score)
        lines = [f"{'✓' if r.get('enabled', True) else '✗'} {r.get('name')}"
                 + (" (tested)" if r.get("tested") else "") for r in rs]
        entry = {
            "techniqueID": tid,
            "score": score,
            "enabled": True,
            "comment": "\n".join(lines),
            "metadata": [{"name": "rule", "value": r.get("name")} for r in rs],
            "showSubtechniques": True,
        }
        if not enabled:
            entry["color"] = "#9ca3af"  # only disabled rules
        if alert_counts and alert_counts.get(tid):
            entry["metadata"].append({"name": "alerts (30d)", "value": str(alert_counts[tid])})
        techniques.append(entry)
    version = str(catalog.get("attack_version") or "").split(".")[0] or "17"
    return {
        "name": name,
        "versions": {"attack": version, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Generated by SiemLess. Score = number of enabled rules mapped to the technique.",
        "techniques": techniques,
        "gradient": {"colors": ["#d9f0d3", "#5aae61", "#1b7837"], "minValue": 0, "maxValue": max_score},
        "legendItems": [
            {"label": "Covered by enabled rules", "color": "#5aae61"},
            {"label": "Only disabled rules", "color": "#9ca3af"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#205b8f",
        "selectSubtechniquesWithParent": False,
        "layout": {"layout": "side", "showName": True, "showID": True, "expandedSubtechniques": "annotated"},
    }
