"""
Sigma ⇄ SiemLess rule conversion.

Import supports the parts of the Sigma specification (v2) that SiemLess can
evaluate exactly:

* selections as maps (AND), lists of maps (OR) and keyword lists
* condition expressions with ``and`` / ``or`` / ``not`` / parentheses,
  ``1 of x*`` / ``all of x*`` / ``1 of them`` / ``all of them`` and
  condition lists
* value wildcards (``*``, ``?``, ``\\`` escapes) and ``null``
* modifiers ``contains`` ``startswith`` ``endswith`` ``all`` ``re`` ``cidr``
  ``gt`` ``gte`` ``lt`` ``lte`` ``exists`` ``windash`` ``cased`` (warning)
* correlation rules of type ``event_count`` and ``value_count`` referencing a
  rule in the same document set, and the legacy ``| count() by x > n``
  aggregation
* ``timeframe`` / ``timespan``, ``level``, ``status``, ATT&CK ``tags``

Anything else (``base64``, ``utf16``, ``fieldref``, ``expand``, ``temporal``
correlations…) raises :class:`SigmaConversionError` with a reason, so a bulk
import can report exactly why a rule was skipped instead of importing a rule
that silently matches the wrong thing.

Export produces Sigma YAML from any SiemLess rule. Threshold and distinct
count rules become a base rule plus a Sigma correlation rule; SiemLess-only
semantics (impossible travel, group_by of single-event rules) are kept in a
``siemless:`` custom attribute so a round trip is lossless.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

import yaml

from app.services.detection.evaluator import is_group
from app.services.detection.library import TECHNIQUE_RE
from app.services.sigma.logsources import (
    LogSource,
    LOGSOURCES,
    logsource_for,
    match_logsource,
    path_to_sigma_field,
    sigma_field_to_path,
)

SIGMA_NAMESPACE = uuid.UUID("8a7c1e7e-4d1b-4c55-9f0e-5ea2b1e55001")

LEVEL_TO_SEVERITY = {
    "informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical",
}
SEVERITY_TO_LEVEL = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}

TACTICS = {
    "reconnaissance": "Reconnaissance", "resource_development": "Resource Development",
    "initial_access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation", "defense_evasion": "Defense Evasion",
    "stealth": "Stealth", "defense_impairment": "Defense Impairment",
    "credential_access": "Credential Access", "discovery": "Discovery",
    "lateral_movement": "Lateral Movement", "collection": "Collection",
    "command_and_control": "Command and Control", "exfiltration": "Exfiltration",
    "impact": "Impact",
}
TACTIC_TO_TAG = {v.lower(): k for k, v in TACTICS.items()}
TACTIC_TO_TAG["command & control"] = "command_and_control"

UNSUPPORTED_MODIFIERS = {"base64", "base64offset", "utf16le", "utf16be", "utf16", "wide",
                         "expand", "minute", "hour", "day", "week", "month", "year"}


class SigmaConversionError(ValueError):
    """The Sigma rule uses a feature SiemLess cannot evaluate faithfully."""


@dataclass
class ConvertedRule:
    rule: dict                       # kwargs for CorrelationRule
    warnings: list[str] = field(default_factory=list)
    sigma_id: Optional[str] = None
    title: str = ""
    logsource: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Value handling
# ---------------------------------------------------------------------------

def _has_wildcard(value: str) -> bool:
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\":
            i += 2
            continue
        if ch in "*?":
            return True
        i += 1
    return False


def _unescape(value: str) -> str:
    return re.sub(r"\\([*?\\])", r"\1", value)


def _to_fnmatch(value: str) -> str:
    """Sigma wildcard string → fnmatch pattern (escapes [ and literal * ?)."""
    out = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            nxt = value[i + 1]
            out.append("[*]" if nxt == "*" else "[?]" if nxt == "?" else "\\")
            i += 2
            continue
        if ch == "[":
            out.append("[[]")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _string_leaf(path: str, value: str, mode: str) -> dict:
    """Build a leaf for one string value under contains/startswith/endswith/equals."""
    if not _has_wildcard(value):
        op = {"equals": "equals", "contains": "contains", "startswith": "startswith",
              "endswith": "endswith"}[mode]
        return {"field": path, "op": op, "value": _unescape(value)}
    # Fold leading/trailing * into the operator when the middle is literal
    core = value
    lead = core.startswith("*")
    trail = core.endswith("*") and not core.endswith("\\*")
    inner = core[1 if lead else 0: len(core) - 1 if trail else len(core)]
    if inner and not _has_wildcard(inner):
        if mode == "contains" or (lead and trail):
            return {"field": path, "op": "contains", "value": _unescape(inner)}
        if mode in ("equals", "startswith") and trail and not lead:
            return {"field": path, "op": "startswith", "value": _unescape(inner)}
        if mode in ("equals", "endswith") and lead and not trail:
            return {"field": path, "op": "endswith", "value": _unescape(inner)}
    pattern = value
    if mode == "contains":
        pattern = f"*{value}*"
    elif mode == "startswith":
        pattern = f"{value}*"
    elif mode == "endswith":
        pattern = f"*{value}"
    return {"field": path, "op": "wildcard", "value": _to_fnmatch(pattern)}


def _windash_variants(value: str) -> list[str]:
    out = {value}
    for a, b in (("-", "/"), ("/", "-"), ("-", "–"), ("-", "—"), ("-", "―")):
        out.add(re.sub(rf"(^|\s){re.escape(a)}", lambda m: m.group(1) + b, value))
    return sorted(out)


def _field_item(ls: LogSource, key: str, raw_value: Any, warnings: list[str]) -> dict:
    """Convert one ``field|mod1|mod2: value(s)`` entry into a condition node."""
    parts = key.split("|")
    name, mods = parts[0], [m.lower() for m in parts[1:]]
    for m in mods:
        if m in UNSUPPORTED_MODIFIERS:
            raise SigmaConversionError(f"modifier '{m}' is not supported (field {name})")
    known = {"contains", "startswith", "endswith", "all", "re", "cidr", "gt", "gte", "lt", "lte",
             "exists", "windash", "cased", "fieldref", "i", "m", "s"}
    for m in mods:
        if m not in known:
            raise SigmaConversionError(f"unknown modifier '{m}' (field {name})")
    if "cased" in mods:
        warnings.append(f"{name}: 'cased' ignored — SiemLess string matching is case-insensitive")
    if not name:
        raise SigmaConversionError("field-less modifiers in a selection map are not supported")

    path = sigma_field_to_path(ls, name)
    values = raw_value if isinstance(raw_value, list) else [raw_value]
    match_all = "all" in mods

    if "fieldref" in mods:
        mode = next((m for m in ("contains", "startswith", "endswith") if m in mods), "equals")
        leaves = [{"field": path, "op": mode, "value_field": sigma_field_to_path(ls, str(v))} for v in values]
        return _combine(leaves, "AND" if match_all else "OR")

    if "exists" in mods:
        v = values[0]
        return {"field": path, "op": "exists", "value": bool(v) and str(v).lower() != "false"}

    for num_op in ("gt", "gte", "lt", "lte"):
        if num_op in mods:
            leaves = [{"field": path, "op": num_op, "value": v} for v in values]
            return _combine(leaves, "AND" if match_all else "OR")

    if "re" in mods:
        leaves = [{"field": path, "op": "regex", "value": str(v)} for v in values]
        return _combine(leaves, "AND" if match_all else "OR")

    if "cidr" in mods:
        leaf = {"field": path, "op": "cidr", "value": [str(v) for v in values]}
        if match_all:
            leaf["all"] = True
        return leaf

    mode = "equals"
    for m in ("contains", "startswith", "endswith"):
        if m in mods:
            mode = m

    if "windash" in mods:
        # Each original value matches if ANY of its dash spellings matches;
        # |all then requires every original value (not every spelling).
        groups = [
            _combine([_string_leaf(path, variant, mode) for variant in _windash_variants(str(v))], "OR")
            for v in values
        ]
        return _combine(groups, "AND" if match_all else "OR")

    leaves: list[dict] = []
    nulls = 0
    for v in values:
        if v is None:
            nulls += 1
            leaves.append({"field": path, "op": "exists", "value": False})
        elif isinstance(v, bool):
            leaves.append({"field": path, "op": "equals", "value": v})
        elif isinstance(v, (int, float)):
            leaves.append({"field": path, "op": mode if mode != "equals" else "equals", "value": str(v)})
        else:
            leaves.append(_string_leaf(path, str(v), mode))

    # Merge plain same-op leaves back into one list-valued leaf (keeps rules readable)
    if len(leaves) > 1 and not nulls:
        ops = {lf["op"] for lf in leaves}
        if len(ops) == 1 and ops <= {"equals", "contains", "startswith", "endswith", "wildcard"}:
            op = ops.pop()
            merged = {"field": path, "op": "in" if op == "equals" else op,
                      "value": [lf["value"] for lf in leaves]}
            if match_all:
                if op == "equals":
                    merged["op"] = "equals"
                merged["all"] = True
            return merged
    return _combine(leaves, "AND" if match_all else "OR")


def _combine(nodes: list[dict], operator: str) -> dict:
    flat: list[dict] = []
    for n in nodes:
        if is_group(n) and not n.get("negate") and str(n.get("operator", "AND")).upper() == operator \
                and set(n) <= {"operator", "filters"}:
            flat.extend(n["filters"])
        else:
            flat.append(n)
    if len(flat) == 1:
        return flat[0]
    return {"operator": operator, "filters": flat}


def _negate(node: dict) -> dict:
    node = dict(node)
    node["negate"] = not node.get("negate", False)
    if not node["negate"]:
        node.pop("negate")
    return node


def _selection(ls: LogSource, name: str, body: Any, warnings: list[str]) -> dict:
    if isinstance(body, dict):
        if not body:
            raise SigmaConversionError(f"selection '{name}' is empty")
        return _combine([_field_item(ls, k, v, warnings) for k, v in body.items()], "AND")
    if isinstance(body, list):
        if body and all(isinstance(b, dict) for b in body):
            return _combine([_selection(ls, name, b, warnings) for b in body], "OR")
        if all(not isinstance(b, (dict, list)) for b in body):
            return _combine([_string_leaf("_text", str(b), "contains") for b in body], "OR")
        raise SigmaConversionError(f"selection '{name}' mixes maps and keywords")
    if isinstance(body, (str, int)):
        return _string_leaf("_text", str(body), "contains")
    raise SigmaConversionError(f"selection '{name}' has an unsupported shape")


# ---------------------------------------------------------------------------
# Condition expression parser
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\s*(\(|\)|[^\s()]+)")


class _CondParser:
    def __init__(self, text: str, selections: dict[str, dict]):
        self.tokens = [t for t in _TOKEN_RE.findall(text) if t]
        self.pos = 0
        self.sel = selections

    def peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SigmaConversionError("unexpected end of condition")
        self.pos += 1
        return tok

    def parse(self) -> dict:
        node = self.parse_or()
        if self.peek() is not None:
            raise SigmaConversionError(f"unexpected token '{self.peek()}' in condition")
        return node

    def parse_or(self) -> dict:
        nodes = [self.parse_and()]
        while (self.peek() or "").lower() == "or":
            self.take()
            nodes.append(self.parse_and())
        return _combine(nodes, "OR")

    def parse_and(self) -> dict:
        nodes = [self.parse_not()]
        while (self.peek() or "").lower() == "and":
            self.take()
            nodes.append(self.parse_not())
        return _combine(nodes, "AND")

    def parse_not(self) -> dict:
        if (self.peek() or "").lower() == "not":
            self.take()
            return _negate(self.parse_not())
        return self.parse_atom()

    def _matching(self, pattern: str) -> list[dict]:
        if pattern == "them":
            names = [n for n in self.sel if not n.startswith("_")]
        else:
            rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
            names = [n for n in self.sel if rx.match(n)]
        if not names:
            raise SigmaConversionError(f"'{pattern}' matches no selection")
        return [self.sel[n] for n in names]

    def parse_atom(self) -> dict:
        tok = self.take()
        low = tok.lower()
        if tok == "(":
            node = self.parse_or()
            if self.take() != ")":
                raise SigmaConversionError("unbalanced parentheses in condition")
            return node
        if low in ("1", "any", "all") and (self.peek() or "").lower() == "of":
            self.take()
            target = self.take()
            nodes = self._matching(target)
            return _combine(nodes, "AND" if low == "all" else "OR")
        if re.fullmatch(r"\d+", low) and (self.peek() or "").lower() == "of":
            raise SigmaConversionError(f"'{tok} of' is not supported (only '1 of' and 'all of')")
        if tok in self.sel:
            return self.sel[tok]
        raise SigmaConversionError(f"condition references unknown selection '{tok}'")


_AGG_RE = re.compile(
    r"^\s*count\(\s*(?P<field>[\w.\-]*)\s*\)\s*(?:by\s+(?P<group>[\w.\-]+)\s*)?(?P<op>>=|>|==|=)\s*(?P<n>\d+)\s*$",
    re.IGNORECASE,
)


def parse_timespan(value: Any) -> int:
    if isinstance(value, int):
        return value
    m = re.fullmatch(r"\s*(\d+)\s*([smhdM]?)\s*", str(value))
    if not m:
        raise SigmaConversionError(f"cannot parse timespan '{value}'")
    n, unit = int(m.group(1)), m.group(2) or "s"
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400, "M": 2592000}[unit]


def format_timespan(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0 and seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------

def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:80] or "rule"


def _attack_from_tags(tags: list) -> tuple[Optional[str], list[str], list[str]]:
    tactic = None
    techniques: list[str] = []
    other: list[str] = []
    for tag in tags or []:
        t = str(tag).strip()
        low = t.lower()
        if low.startswith("attack."):
            rest = low[len("attack."):]
            if re.fullmatch(r"t\d{4}(\.\d{3})?", rest):
                tid = rest.upper()
                try:
                    from app.services.attack.coverage import current_technique_id
                    tid = current_technique_id(tid)
                except Exception:  # catalog missing — keep the tag as written
                    pass
                if tid not in techniques:
                    techniques.append(tid)
                continue
            if rest in TACTICS:
                tactic = tactic or TACTICS[rest]
                continue
            if re.fullmatch(r"[gs]\d{4}", rest):  # groups / software
                other.append(t)
                continue
        other.append(t)
    return tactic, techniques, other


def _base_rule(doc: dict, enable: bool) -> ConvertedRule:
    warnings: list[str] = []
    title = str(doc.get("title") or "").strip()
    if not title:
        raise SigmaConversionError("rule has no title")
    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaConversionError("rule has no detection.condition")

    logsource = doc.get("logsource") or {}
    ls = match_logsource(logsource)
    enabled = enable
    if ls is None:
        ls = next(l for l in LOGSOURCES if l.key == "siemless")
        warnings.append(
            f"no SiemLess log source for logsource {logsource}; imported disabled — "
            "fields are resolved against parsed_fields"
        )
        enabled = False
        log_type_filter = None
    else:
        log_type_filter = list(ls.log_types) if ls.log_types else None

    selections: dict[str, dict] = {}
    for name, body in detection.items():
        if name in ("condition", "timeframe"):
            continue
        selections[name] = _selection(ls, name, body, warnings)

    raw_conditions = detection["condition"]
    if isinstance(raw_conditions, str):
        raw_conditions = [raw_conditions]
    threshold, group_by, distinct = 1, None, None
    trees = []
    for cond in raw_conditions:
        expr, _, agg = str(cond).partition("|")
        trees.append(_CondParser(expr, selections).parse())
        if agg.strip():
            m = _AGG_RE.match(agg)
            if not m:
                raise SigmaConversionError(f"unsupported aggregation '{agg.strip()}'")
            n = int(m.group("n"))
            threshold = n + 1 if m.group("op") == ">" else n
            if m.group("field"):
                distinct = sigma_field_to_path(ls, m.group("field"))
            if m.group("group"):
                group_by = sigma_field_to_path(ls, m.group("group"))
            warnings.append("legacy '| count()' aggregation converted to a threshold rule")
    detection_tree = _combine(trees, "OR")

    filters = []
    if log_type_filter:
        filters.append({"field": "log_type", "op": "in" if len(log_type_filter) > 1 else "equals",
                        "value": log_type_filter if len(log_type_filter) > 1 else log_type_filter[0]})
    filters.extend(dict(f) for f in ls.filters)  # e.g. Sysmon category / Windows channel
    filters.append(detection_tree)
    condition = _combine(filters, "AND")
    if not is_group(condition):
        condition = {"operator": "AND", "filters": [condition]}
    condition = dict(condition)

    custom = doc.get("siemless") or {}
    condition["group_by"] = group_by or custom.get("group_by") or ls.default_group_by
    if distinct:
        condition["distinct"] = distinct
    if custom.get("correlation"):
        condition["correlation"] = custom["correlation"]
        if custom["correlation"].get("type") == "impossible_travel":
            threshold = 2

    timeframe = detection.get("timeframe")
    time_window = parse_timespan(timeframe) if timeframe else int(custom.get("time_window") or 3600)

    tactic, techniques, other_tags = _attack_from_tags(doc.get("tags") or [])
    status = str(doc.get("status") or "").lower()
    if status in ("deprecated", "unsupported"):
        warnings.append(f"Sigma status is '{status}'; imported disabled")
        enabled = False
    level = str(doc.get("level") or "medium").lower()
    severity = LEVEL_TO_SEVERITY.get(level, "medium")

    description = str(doc.get("description") or "").strip()
    extras = []
    if doc.get("falsepositives"):
        extras.append("False positives: " + "; ".join(str(f) for f in doc["falsepositives"]))
    if doc.get("references"):
        extras.append("References: " + " ".join(str(r) for r in doc["references"]))
    if doc.get("author"):
        extras.append(f"Sigma author: {doc['author']}")
    if extras:
        description = (description + "\n\n" + "\n".join(extras)).strip()

    sigma_id = str(doc.get("id")) if doc.get("id") else None
    uid = custom.get("rule_uid") or (f"sigma-{sigma_id}" if sigma_id else f"sigma-{_slug(title)}")
    rule = {
        "rule_uid": uid[:100],
        "name": title[:255],
        "description": description or None,
        "enabled": enabled,
        "severity": severity,
        "category": custom.get("category") or _category_for(ls),
        "condition": condition,
        "threshold": threshold,
        "time_window": time_window,
        "mitre_tactic": tactic,
        "mitre_technique": techniques[0] if techniques else None,
        "mitre_techniques": techniques or None,
        "alert_title_template": custom.get("alert_title") or f"{title[:400]} ({{group}})",
        "alert_description_template": custom.get("alert_description") or (
            f"Sigma rule '{title[:300]}' matched {{count}} event(s) for {{group}}."
        ),
        "tags": sorted(set(["sigma", *other_tags]))[:50],
        "source": "sigma",
    }
    return ConvertedRule(rule=rule, warnings=warnings, sigma_id=sigma_id, title=title,
                         logsource=dict(logsource))


def _category_for(ls: LogSource) -> str:
    return {
        "aws_cloudtrail": "cloud", "okta": "identity", "azure_signin": "authentication",
        "kubernetes_audit": "kubernetes", "linux_sshd": "authentication", "linux_sudo": "system",
        "windows_security": "authentication", "webserver": "application", "firewall": "network",
    }.get(ls.key, "system")


def _apply_correlation(doc: dict, base: ConvertedRule) -> ConvertedRule:
    corr = doc["correlation"]
    ctype = str(corr.get("type", "")).lower()
    if ctype not in ("event_count", "value_count"):
        raise SigmaConversionError(f"correlation type '{ctype}' is not supported")
    ls = match_logsource(base.logsource) or next(l for l in LOGSOURCES if l.key == "siemless")
    cond = corr.get("condition") or {}
    if "gte" in cond:
        threshold = int(cond["gte"])
    elif "gt" in cond:
        threshold = int(cond["gt"]) + 1
    else:
        raise SigmaConversionError("correlation condition must use gte or gt")
    if set(cond) - {"gte", "gt", "field"}:
        raise SigmaConversionError(f"correlation condition {cond} not supported (upper bounds / eq)")
    rule = dict(base.rule)
    condition = dict(rule["condition"])
    group_by = corr.get("group-by") or []
    if isinstance(group_by, str):
        group_by = [group_by]
    warnings = list(base.warnings)
    if group_by:
        if len(group_by) > 1:
            warnings.append(f"correlation groups by {group_by}; SiemLess groups by the first field only")
        condition["group_by"] = sigma_field_to_path(ls, group_by[0])
    else:
        # No group-by in Sigma means one global count, not the base rule's default key
        condition["group_by"] = None
    if ctype == "value_count":
        field_name = cond.get("field")
        if not field_name:
            raise SigmaConversionError("value_count correlation needs condition.field")
        condition["distinct"] = sigma_field_to_path(ls, field_name)
    rule["condition"] = condition
    rule["threshold"] = threshold
    if corr.get("timespan"):
        rule["time_window"] = parse_timespan(corr["timespan"])
    title = str(doc.get("title") or base.title)
    custom = doc.get("siemless") or {}
    rule["name"] = title[:255]
    if doc.get("id"):
        rule["rule_uid"] = (custom.get("rule_uid") or f"sigma-{doc['id']}")[:100]
    elif custom.get("rule_uid"):
        rule["rule_uid"] = custom["rule_uid"][:100]
    if doc.get("level"):
        rule["severity"] = LEVEL_TO_SEVERITY.get(str(doc["level"]).lower(), rule["severity"])
    if doc.get("description"):
        rule["description"] = str(doc["description"]).strip()
    tactic, techniques, other = _attack_from_tags(doc.get("tags") or [])
    if techniques:
        rule["mitre_techniques"] = techniques
        rule["mitre_technique"] = techniques[0]
    if tactic:
        rule["mitre_tactic"] = tactic
    if custom.get("alert_title"):
        rule["alert_title_template"] = custom["alert_title"]
    if custom.get("alert_description"):
        rule["alert_description_template"] = custom["alert_description"]
    if custom.get("category"):
        rule["category"] = custom["category"]
    return ConvertedRule(rule=rule, warnings=warnings, sigma_id=str(doc.get("id") or base.sigma_id),
                         title=title, logsource=base.logsource)


def load_documents(text: str) -> list[dict]:
    try:
        docs = [d for d in yaml.safe_load_all(text) if d]
    except yaml.YAMLError as exc:
        raise SigmaConversionError(f"invalid YAML: {exc}") from exc
    for d in docs:
        if not isinstance(d, dict):
            raise SigmaConversionError("each YAML document must be a mapping")
        if "action" in d:
            raise SigmaConversionError("Sigma v1 'action: global/reset/repeat' collections are not supported")
    return docs


def sigma_to_rules(text: str, enable: bool = True) -> list[ConvertedRule]:
    """Convert a Sigma YAML document set into SiemLess rule kwargs."""
    docs = load_documents(text)
    if not docs:
        raise SigmaConversionError("no Sigma documents found")
    bases: dict[str, ConvertedRule] = {}
    base_order: list[ConvertedRule] = []
    correlations = []
    for d in docs:
        if "correlation" in d:
            correlations.append(d)
            continue
        conv = _base_rule(d, enable)
        base_order.append(conv)
        for key in (d.get("id"), d.get("name"), d.get("title")):
            if key:
                bases[str(key)] = conv

    out: list[ConvertedRule] = []
    consumed: set[int] = set()
    for c in correlations:
        refs = c["correlation"].get("rules") or []
        if isinstance(refs, str):
            refs = [refs]
        if len(refs) != 1:
            raise SigmaConversionError("correlations over more than one rule are not supported")
        base = bases.get(str(refs[0]))
        if base is None:
            raise SigmaConversionError(f"correlation references rule '{refs[0]}' not in this document set")
        out.append(_apply_correlation(c, base))
        if not c["correlation"].get("generate", False):
            consumed.add(id(base))
    out.extend(b for b in base_order if id(b) not in consumed)
    return out


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

def _leaf_to_item(ls: LogSource, leaf: dict) -> tuple[str, Any, bool]:
    """Return (sigma key with modifiers, value, negated)."""
    op = leaf.get("op", "equals")
    value = leaf.get("value")
    negated = bool(leaf.get("negate"))
    base_op = {"not_equals": "equals", "not_contains": "contains", "not_in": "in"}.get(op, op)
    if base_op != op:
        negated = not negated
    name = path_to_sigma_field(ls, leaf.get("field", ""))
    mods: list[str] = []
    if leaf.get("value_field"):
        mods.append("fieldref")
        if base_op in ("contains", "startswith", "endswith"):
            mods.append(base_op)
        return "|".join([name, *mods]), path_to_sigma_field(ls, leaf["value_field"]), negated

    def esc(v: Any) -> Any:
        if isinstance(v, str):
            return v.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
        return v

    if base_op in ("equals", "in"):
        out = [esc(v) for v in value] if isinstance(value, list) else esc(value)
    elif base_op in ("contains", "startswith", "endswith"):
        mods.append(base_op)
        out = [esc(v) for v in value] if isinstance(value, list) else esc(value)
    elif base_op == "wildcard":
        def fn_to_sigma(p: str) -> str:
            return p.replace("[*]", "\\*").replace("[?]", "\\?").replace("[[]", "[")
        out = [fn_to_sigma(str(v)) for v in value] if isinstance(value, list) else fn_to_sigma(str(value))
    elif base_op == "regex":
        mods.append("re")
        out = value
    elif base_op == "cidr":
        mods.append("cidr")
        out = value
    elif base_op in ("gt", "gte", "lt", "lte"):
        mods.append(base_op)
        out = value
    elif base_op == "exists":
        mods.append("exists")
        out = True if value is None else bool(value)
    else:
        raise SigmaConversionError(f"cannot export operator '{op}'")
    if leaf.get("all"):
        mods.append("all")
    key = "|".join([name, *mods])
    return key, out, negated


class _Emitter:
    def __init__(self, ls: LogSource):
        self.ls = ls
        self.detection: dict[str, Any] = {}
        self.counters = {"selection": 0, "filter": 0}

    def _name(self, kind: str) -> str:
        self.counters[kind] += 1
        n = self.counters[kind]
        return kind if n == 1 else f"{kind}_{n}"

    def add(self, kind: str, body: Any) -> str:
        name = self._name(kind)
        self.detection[name] = body
        return name

    def emit(self, node: dict) -> str:
        if not is_group(node):
            key, value, negated = _leaf_to_item(self.ls, node)
            name = self.add("filter" if negated else "selection", {key: value})
            return f"not {name}" if negated else name

        op = str(node.get("operator", "AND")).upper()
        children = node.get("filters") or []
        parts: list[str] = []
        if op == "AND":
            merged: dict[str, Any] = {}
            rest: list[dict] = []
            for child in children:
                if not is_group(child):
                    key, value, negated = _leaf_to_item(self.ls, child)
                    if not negated and key not in merged:
                        merged[key] = value
                        continue
                rest.append(child)
            if merged:
                parts.append(self.add("selection", merged))
            for child in rest:
                parts.append(self._wrap(self.emit(child)))
            expr = " and ".join(parts) if parts else "selection"
        else:
            # OR of plain positive leaves → one selection as a list of maps
            if children and all(not is_group(c) for c in children):
                items = [_leaf_to_item(self.ls, c) for c in children]
                if not any(neg for _, _, neg in items):
                    expr = self.add("selection", [{k: v} for k, v, _ in items])
                    return f"not {expr}" if node.get("negate") else expr
            parts = [self._wrap(self.emit(c)) for c in children]
            expr = " or ".join(parts)
        if node.get("negate"):
            return f"not ({expr})"
        return expr

    @staticmethod
    def _wrap(expr: str) -> str:
        simple = re.fullmatch(r"(not )?[\w]+", expr)
        return expr if simple else f"({expr})"


def _split_log_type(condition: dict) -> tuple[list[str], dict]:
    """Pull a top-level ``log_type`` equals/in filter out of an AND group."""
    if not is_group(condition) or str(condition.get("operator", "AND")).upper() != "AND" or condition.get("negate"):
        return [], condition
    log_types: list[str] = []
    rest = []
    for f in condition.get("filters") or []:
        if (not is_group(f) and f.get("field") == "log_type" and f.get("op") in ("equals", "in")
                and not f.get("negate") and not log_types):
            v = f.get("value")
            log_types = [str(x) for x in v] if isinstance(v, list) else [str(v)]
            continue
        rest.append(f)
    return log_types, {"operator": "AND", "filters": rest}


def _stable_id(seed: str) -> str:
    return str(uuid.uuid5(SIGMA_NAMESPACE, seed))


def rule_to_sigma(rule: Any) -> tuple[str, list[str]]:
    """Export a CorrelationRule (or DetectionSpec / dict) as Sigma YAML."""
    get = (lambda k, d=None: rule.get(k, d)) if isinstance(rule, dict) else (lambda k, d=None: getattr(rule, k, d))
    warnings: list[str] = []
    name = get("name")
    uid = get("rule_uid") or (get("id") if isinstance(get("id"), str) else None) or _slug(name)
    condition = dict(get("condition") or {})
    group_by = condition.pop("group_by", None)
    distinct = condition.pop("distinct", None)
    correlation = condition.pop("correlation", None)
    threshold = int(get("threshold") or 1)
    time_window = int(get("time_window") or 300)

    # DetectionSpec carries mitre/alert as nested models
    mitre = get("mitre")
    if mitre is not None and not isinstance(mitre, dict):
        mitre = mitre.model_dump()
    techniques = list(get("mitre_techniques") or (mitre or {}).get("techniques") or [])
    if not techniques and get("mitre_technique"):
        techniques = [get("mitre_technique")]
    tactic = get("mitre_tactic") or (mitre or {}).get("tactic")
    alert = get("alert")
    if alert is not None and not isinstance(alert, dict):
        alert = alert.model_dump()
    alert_title = get("alert_title_template") or (alert or {}).get("title")
    alert_desc = get("alert_description_template") or (alert or {}).get("description")

    log_types, detection_tree = _split_log_type(condition)
    if log_types:
        ls, used = logsource_for(log_types, detection_tree["filters"])
        # The log source's own filters (Sysmon category, channel...) are implied by the logsource block
        detection_tree = {"operator": "AND",
                          "filters": [f for i, f in enumerate(detection_tree["filters"]) if i not in used]}
    else:
        ls = next(l for l in LOGSOURCES if l.key == "siemless")
    if log_types and ls.key == "siemless":
        detection_tree = {"operator": "AND", "filters": [
            {"field": "log_type", "op": "in", "value": log_types}, *detection_tree["filters"]]}
        warnings.append(f"log types {log_types} have no single Sigma logsource; exported as product: siemless")

    emitter = _Emitter(ls)
    if detection_tree.get("filters"):
        cond_expr = emitter.emit(detection_tree)
    else:
        emitter.detection["selection"] = {"siemless.log_type|exists": True}
        cond_expr = "selection"
    detection = dict(emitter.detection)
    detection["condition"] = cond_expr

    tags = []
    if tactic and tactic.lower() in TACTIC_TO_TAG:
        tags.append(f"attack.{TACTIC_TO_TAG[tactic.lower()]}")
    tags.extend(f"attack.{t.lower()}" for t in techniques if TECHNIQUE_RE.match(t))

    base_id = _stable_id(uid)
    custom: dict[str, Any] = {"rule_uid": uid}
    if group_by:
        custom["group_by"] = group_by
    if alert_title:
        custom["alert_title"] = alert_title
    if alert_desc:
        custom["alert_description"] = alert_desc
    if get("category"):
        custom["category"] = get("category")
    if correlation:
        custom["correlation"] = correlation
        custom["time_window"] = time_window
        warnings.append(
            f"'{correlation.get('type')}' has no Sigma equivalent; kept in the 'siemless' custom attribute"
        )
    elif threshold == 1:
        custom["time_window"] = time_window

    base_doc: dict[str, Any] = {
        "title": name,
        "id": base_id,
        "status": "test",
        "description": get("description") or name,
        "author": "SiemLess",
        "tags": tags or None,
        "logsource": dict(ls.sigma),
        "detection": detection,
        "falsepositives": list(get("falsepositives") or []) or ["Unknown"],
        "level": SEVERITY_TO_LEVEL.get(get("severity") or "medium", "medium"),
    }
    refs = get("references")
    if refs:
        base_doc["references"] = list(refs)

    docs = []
    needs_correlation = not correlation and (threshold > 1 or distinct)
    if needs_correlation:
        base_doc["title"] = f"{name} (base)"
        base_doc["name"] = _slug(uid) + "-base"
        base_custom = {"rule_uid": f"{uid}-base", "group_by": group_by} if group_by else {"rule_uid": f"{uid}-base"}
        base_doc["siemless"] = base_custom
        corr_doc: dict[str, Any] = {
            "title": name,
            "id": _stable_id(uid + ":correlation"),
            "status": "test",
            "description": get("description") or name,
            "author": "SiemLess",
            "tags": tags or None,
            "correlation": {
                "type": "value_count" if distinct else "event_count",
                "rules": [base_doc["name"]],
                "group-by": [path_to_sigma_field(ls, group_by)] if group_by else None,
                "timespan": format_timespan(time_window),
                "condition": ({"gte": threshold, "field": path_to_sigma_field(ls, distinct)}
                              if distinct else {"gte": threshold}),
            },
            "level": base_doc["level"],
            "siemless": custom,
        }
        if not group_by:
            corr_doc["correlation"].pop("group-by")
        docs = [base_doc, corr_doc]
    else:
        base_doc["siemless"] = custom
        docs = [base_doc]

    for d in docs:
        for k in [k for k, v in d.items() if v is None]:
            d.pop(k)
    text = yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True, width=120)
    return text, warnings
