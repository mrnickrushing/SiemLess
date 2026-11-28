"""
Detection-as-code command line.

    python -m app.cli.detections test [--format text|json|junit|markdown] [--output FILE]
    python -m app.cli.detections export-sigma OUTPUT_DIR
    python -m app.cli.detections import-sigma PATH [PATH...] [--write-dir DIR] [--report FILE]
    python -m app.cli.detections coverage [--format text|json|navigator] [--output FILE]
    python -m app.cli.detections validate [--format text|json|markdown] [--sigma SIGMA_RULES_DIR]

Runs offline: it never starts the server or touches a database, so it works
in CI and on a laptop without Postgres.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

# Importing app modules instantiates Settings, which refuses to load without
# an admin password and a non-default secret. Neither is used offline.
os.environ.setdefault("DEBUG", "true")
os.environ.setdefault("ADMIN_PASSWORD", "offline-cli-" + secrets.token_hex(8))
os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))
os.environ.setdefault("SYSLOG_ENABLED", "false")

from app.services.detection.harness import run_library  # noqa: E402
from app.services.detection.library import load_library  # noqa: E402


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).parent.mkdir(parents=True, exist_ok=True)
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


# ---------------------------------------------------------------------------
# test
# ---------------------------------------------------------------------------

def _junit(report) -> str:
    by_rule: dict[str, list] = {}
    for r in report.results:
        by_rule.setdefault(r.rule, []).append(r)
    lines = ['<?xml version="1.0" encoding="UTF-8"?>']
    total = len(report.results) + len(report.problems)
    failures = len(report.failures()) + len(report.problems)
    lines.append(f'<testsuites name="siemless-detections" tests="{total}" failures="{failures}">')
    for rule, cases in sorted(by_rule.items()):
        nfail = sum(not c.passed for c in cases)
        lines.append(f'  <testsuite name={quoteattr(rule)} tests="{len(cases)}" failures="{nfail}">')
        for c in cases:
            lines.append(f'    <testcase classname={quoteattr(rule)} name={quoteattr(c.name)}>')
            if not c.passed:
                msg = c.error or f"expected {c.expect}, got {c.alerts} alert(s) ({c.matched_events}/{c.total_events} events matched)"
                lines.append(f"      <failure message={quoteattr(msg)}>{escape(msg)}</failure>")
            lines.append("    </testcase>")
        lines.append("  </testsuite>")
    if report.problems:
        lines.append(f'  <testsuite name="library-contract" tests="{len(report.problems)}" failures="{len(report.problems)}">')
        for p in report.problems:
            lines.append(f'    <testcase classname="library-contract" name={quoteattr(p)}><failure message={quoteattr(p)}/></testcase>')
        lines.append("  </testsuite>")
    lines.append("</testsuites>")
    return "\n".join(lines) + "\n"


def _markdown(report) -> str:
    specs = {s.id: s for s in load_library()}
    by_rule: dict[str, list] = {}
    for r in report.results:
        by_rule.setdefault(r.rule, []).append(r)
    passed = sum(r.passed for r in report.results)
    status = "✅ all detection tests passed" if report.ok else "❌ detection tests failed"
    out = [f"### {status}", "",
           f"{len(specs)} rules · {len(report.results)} cases · {passed} passed · "
           f"{len(report.results) - passed} failed", ""]
    if report.problems:
        out += ["**Library contract problems**", ""] + [f"- {p}" for p in report.problems] + [""]
    out += ["| Rule | ATT&CK | Fires | Stays quiet | Result |", "|---|---|---|---|---|"]
    for uid in sorted(by_rule):
        cases = by_rule[uid]
        pos = [c for c in cases if c.expect != "no_alert"]
        neg = [c for c in cases if c.expect == "no_alert"]
        ok = all(c.passed for c in cases)
        spec = specs.get(uid)
        techs = ", ".join(spec.mitre.techniques) if spec else ""
        out.append(
            f"| `{uid}` | {techs} | {sum(c.passed for c in pos)}/{len(pos)} | "
            f"{sum(c.passed for c in neg)}/{len(neg)} | {'✅' if ok else '❌'} |"
        )
    fails = report.failures()
    if fails:
        out += ["", "**Failures**", ""]
        for c in fails:
            out.append(f"- `{c.rule}` — {c.name}: expected {c.expect}, got {c.alerts} alert(s)"
                       + (f" ({c.error})" if c.error else ""))
    return "\n".join(out) + "\n"


def cmd_test(args) -> int:
    report = run_library()
    if args.format == "json":
        _write(json.dumps({"ok": report.ok, "problems": report.problems,
                           "results": [r.as_dict() for r in report.results]}, indent=2) + "\n", args.output)
    elif args.format == "junit":
        _write(_junit(report), args.output)
    elif args.format == "markdown":
        _write(_markdown(report), args.output)
    else:
        lines = []
        for r in report.results:
            mark = "PASS" if r.passed else "FAIL"
            lines.append(f"{mark}  {r.rule:40} {r.name}"
                         + ("" if r.passed else f"  [expected {r.expect}, got {r.alerts} alert(s)]"))
        for p in report.problems:
            lines.append(f"FAIL  library contract: {p}")
        passed = sum(r.passed for r in report.results)
        lines.append(f"\n{passed}/{len(report.results)} cases passed, {len(report.problems)} contract problem(s)")
        _write("\n".join(lines) + "\n", args.output)
    return 0 if report.ok else 1


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------

def cmd_export_sigma(args) -> int:
    from app.services.sigma import rule_to_sigma

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    for spec in load_library():
        text, warnings = rule_to_sigma(spec)
        (out / f"{spec.id}.yml").write_text(text, encoding="utf-8")
        for w in warnings:
            print(f"warning: {spec.id}: {w}", file=sys.stderr)
    print(f"exported {len(load_library())} rules to {out}")
    return 0


def cmd_import_sigma(args) -> int:
    from app.services.sigma import SigmaConversionError, sigma_to_rules

    files: list[Path] = []
    for p in args.paths:
        path = Path(p)
        files.extend(sorted(path.rglob("*.yml")) if path.is_dir() else [path])

    ok = 0
    enabled = 0
    reasons: Counter = Counter()
    by_source: Counter = Counter()
    converted_rows = []
    failed_rows = []
    write_dir = Path(args.write_dir) if args.write_dir else None
    if write_dir:
        write_dir.mkdir(parents=True, exist_ok=True)

    for f in files:
        try:
            rules = sigma_to_rules(f.read_text(encoding="utf-8"), enable=True)
        except SigmaConversionError as exc:
            reason = str(exc)
            # bucket messages like "modifier 'base64' is not supported (field X)"
            bucket = reason.split(" (field")[0].split(" '")[0] if "selection '" in reason else reason.split(" (field")[0]
            reasons[bucket] += 1
            failed_rows.append({"file": str(f), "error": reason})
            continue
        except Exception as exc:  # unexpected → a converter bug worth seeing
            reasons[f"internal error: {type(exc).__name__}"] += 1
            failed_rows.append({"file": str(f), "error": f"{type(exc).__name__}: {exc}"})
            continue
        ok += 1
        for conv in rules:
            if conv.rule["enabled"]:
                enabled += 1
            ls = conv.logsource
            by_source["/".join(str(ls.get(k)) for k in ("product", "service", "category") if ls.get(k))] += 1
            converted_rows.append({"file": str(f), "rule": conv.rule["name"],
                                   "enabled": conv.rule["enabled"], "warnings": conv.warnings})
            if write_dir:
                (write_dir / f"{conv.rule['rule_uid']}.json").write_text(
                    json.dumps(conv.rule, indent=2, default=str), encoding="utf-8")

    total = len(files)
    pct = (100.0 * ok / total) if total else 0.0
    summary = {
        "files": total, "converted": ok, "converted_pct": round(pct, 1),
        "enabled_after_import": enabled,
        "skipped_reasons": dict(reasons.most_common()),
        "converted_by_logsource": dict(by_source.most_common(25)),
    }
    print(json.dumps(summary, indent=2))
    if args.report:
        Path(args.report).write_text(json.dumps(
            {"summary": summary, "converted": converted_rows, "failed": failed_rows}, indent=2), encoding="utf-8")
    return 0 if ok or not total else 1


# ---------------------------------------------------------------------------
# ATT&CK coverage
# ---------------------------------------------------------------------------

def cmd_coverage(args) -> int:
    from app.services.attack.coverage import compute_coverage, navigator_layer

    rules = [s.to_rule_kwargs() for s in load_library()]
    report = run_library()
    tested = {r.rule for r in report.results if r.passed}
    for r in rules:
        r["tested"] = r["rule_uid"] in tested
    if args.format == "navigator":
        _write(json.dumps(navigator_layer(rules, name="SiemLess built-in detections"), indent=2) + "\n", args.output)
        return 0
    cov = compute_coverage(rules)
    if args.format == "json":
        _write(json.dumps(cov, indent=2) + "\n", args.output)
        return 0
    s = cov["summary"]
    lines = [f"ATT&CK Enterprise coverage: {s['covered_techniques']}/{s['total_techniques']} techniques "
             f"({s['coverage_pct']}%) by {s['rules_mapped']} rules", ""]
    for t in cov["tactics"]:
        lines.append(f"{t['name']:22} {t['covered']:3}/{t['total']:<3} {t['coverage_pct']:5.1f}%  "
                     + ", ".join(x["id"] for x in t["techniques"] if x["status"] != "gap"))
    _write("\n".join(lines) + "\n", args.output)
    return 0


# ---------------------------------------------------------------------------
# Attack-emulation validation
# ---------------------------------------------------------------------------

def _validation_markdown(report) -> str:
    total = len(report.attacks)
    with_expect = [a for a in report.attacks if a.expected]
    out = [f"**Detected {report.detected} of {total} emulated attacks** "
           f"({sum(a.passed for a in with_expect)}/{len(with_expect)} attacks had every expected rule fire; "
           f"{sum(b.passed for b in report.benign)}/{len(report.benign)} benign replays stayed quiet)", ""]
    sigma = report.sigma_rules > 0
    head = "| Technique | ATT&CK | Attack | Expected rule(s) | Fired |" + (" SigmaHQ rules fired |" if sigma else "")
    out += [head, "|---|---|---|---|---|" + ("---|" if sigma else "")]
    for a in report.attacks:
        if a.expected:
            fired = "✅" if a.passed else "❌ missing " + ", ".join(f"`{m}`" for m in a.missing)
        else:
            fired = "— gap (documented)"
        expected = ", ".join(f"`{e}`" for e in a.expected) or "—"
        row = (f"| `{a.id}`{' ¹' if a.inferred else ''} | {a.technique} | {a.name} | {expected} | {fired} |")
        if sigma:
            row += " " + (", ".join(f"`{s}`" for s in a.sigma_fired) or "—") + " |"
        out.append(row)
    if any(a.inferred for a in report.attacks):
        out += ["", "¹ technique inferred from the detonation's API calls (the dataset is unlabelled)."]
    gaps = [a for a in report.attacks if a.gap]
    if gaps:
        out += ["", "**Documented gaps**", ""] + [f"- `{a.id}` — {' '.join(a.gap.split())}" for a in gaps]
    bad = [b for b in report.benign if not b.passed]
    if bad:
        out += ["", "**Benign replays that alerted**", ""] + [f"- `{b.id}`: {', '.join(b.violations)}" for b in bad]
    if report.problems:
        out += ["", "**Manifest problems**", ""] + [f"- {p}" for p in report.problems]
    return "\n".join(out) + "\n"


def cmd_validate(args) -> int:
    from app.services.detection.validation import run_validation

    sigma_dir = Path(args.sigma) if args.sigma else None
    report = run_validation(sigma_dir=sigma_dir)
    if args.format == "json":
        _write(json.dumps({
            "ok": report.ok, "detected": report.detected, "attacks_total": len(report.attacks),
            "sigma_rules_loaded": report.sigma_rules, "problems": report.problems,
            "attacks": [a.as_dict() for a in report.attacks],
            "benign": [b.as_dict() for b in report.benign],
        }, indent=2) + "\n", args.output)
    elif args.format == "markdown":
        _write(_validation_markdown(report), args.output)
    else:
        lines = []
        for a in report.attacks:
            status = "PASS" if a.passed else "FAIL"
            if not a.expected:
                status = "GAP "
            fired = ", ".join(sorted(a.fired)) or "nothing"
            line = f"{status}  {a.id:60} {a.technique:10} fired: {fired}"
            if a.missing:
                line += f"  [missing: {', '.join(a.missing)}]"
            if sigma_dir:
                line += f"  | sigma: {', '.join(a.sigma_fired) or 'nothing'}"
            lines.append(line)
        for b in report.benign:
            lines.append(f"{'PASS' if b.passed else 'FAIL'}  benign {b.id:53} "
                         + (f"alerted: {', '.join(b.violations)}" if b.violations else "quiet"))
        for p in report.problems:
            lines.append(f"FAIL  manifest: {p}")
        lines.append("")
        lines.append(f"Detected {report.detected} of {len(report.attacks)} emulated attacks; "
                     f"{sum(b.passed for b in report.benign)}/{len(report.benign)} benign replays quiet")
        if sigma_dir:
            lines.append(f"SigmaHQ ({report.sigma_rules} converted rules for the same log source) detected "
                         f"{sum(1 for a in report.attacks if a.sigma_fired)} of {len(report.attacks)}")
        _write("\n".join(lines) + "\n", args.output)
    return 0 if report.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli.detections", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("test", help="run every rule's positive and negative test cases")
    p.add_argument("--format", choices=["text", "json", "junit", "markdown"], default="text")
    p.add_argument("--output")
    p.set_defaults(func=cmd_test)

    p = sub.add_parser("export-sigma", help="export the rule library as Sigma YAML")
    p.add_argument("output_dir")
    p.set_defaults(func=cmd_export_sigma)

    p = sub.add_parser("import-sigma", help="convert Sigma rules and report what converts")
    p.add_argument("paths", nargs="+")
    p.add_argument("--write-dir", help="write converted rules as JSON here")
    p.add_argument("--report", help="write a JSON report with every file's outcome")
    p.set_defaults(func=cmd_import_sigma)

    p = sub.add_parser("coverage", help="ATT&CK coverage of the rule library")
    p.add_argument("--format", choices=["text", "json", "navigator"], default="text")
    p.add_argument("--output")
    p.set_defaults(func=cmd_coverage)

    p = sub.add_parser("validate", help="replay real attack-emulation logs and check which rules fire")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output")
    p.add_argument("--sigma", metavar="DIR",
                   help="also run the converted Sigma rules (e.g. a SigmaHQ clone) over the same attacks")
    p.set_defaults(func=cmd_validate)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
