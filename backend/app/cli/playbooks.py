"""
Playbook-as-code command line.

    python -m app.cli.playbooks test  [--format text|json|markdown|junit] [--output FILE] [--playbook ID]
    python -m app.cli.playbooks lint
    python -m app.cli.playbooks graph PLAYBOOK_ID          # Mermaid flowchart
    python -m app.cli.playbooks actions                    # the action catalog

Offline: no server, no database, no network. Every action is mocked and
recorded, so the tests assert exactly which external calls a playbook makes.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

os.environ.setdefault("DEBUG", "true")
os.environ.setdefault("ADMIN_PASSWORD", "offline-cli-" + secrets.token_hex(8))
os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))
os.environ.setdefault("SYSLOG_ENABLED", "false")

from app.services.soar.harness import run_case, run_library  # noqa: E402
from app.services.soar.library import lint_library, load_library, load_test_suites, mermaid  # noqa: E402


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).parent.mkdir(parents=True, exist_ok=True)
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


async def _test(args) -> int:
    if args.playbook:
        specs = {s.id: s for s in load_library()}
        suite = load_test_suites().get(args.playbook) or {}
        if args.playbook not in specs:
            print(f"unknown playbook {args.playbook!r}", file=sys.stderr)
            return 2
        results = [await run_case(specs[args.playbook], c) for c in suite.get("cases") or []]
        problems: list[str] = []
    else:
        report = await run_library()
        results, problems = report.results, report.problems
    ok = not problems and all(r.passed for r in results)
    if args.format == "json":
        _write(json.dumps({"ok": ok, "problems": problems, "results": [r.as_dict() for r in results]},
                          indent=2) + "\n", args.output)
    elif args.format == "junit":
        lines = ['<?xml version="1.0" encoding="UTF-8"?>',
                 f'<testsuites name="siemless-playbooks" tests="{len(results) + len(problems)}" '
                 f'failures="{sum(not r.passed for r in results) + len(problems)}">']
        by: dict[str, list] = {}
        for r in results:
            by.setdefault(r.playbook, []).append(r)
        for pb, cases in sorted(by.items()):
            lines.append(f'  <testsuite name={quoteattr(pb)} tests="{len(cases)}" '
                         f'failures="{sum(not c.passed for c in cases)}">')
            for c in cases:
                lines.append(f'    <testcase classname={quoteattr(pb)} name={quoteattr(c.name)}>')
                if not c.passed:
                    msg = "; ".join(c.problems)
                    lines.append(f"      <failure message={quoteattr(msg[:500])}>{escape(msg)}</failure>")
                lines.append("    </testcase>")
            lines.append("  </testsuite>")
        for p in problems:
            lines.append(f'  <testsuite name="library-contract" tests="1" failures="1"><testcase name={quoteattr(p)}>'
                         f'<failure message={quoteattr(p)}/></testcase></testsuite>')
        lines.append("</testsuites>")
        _write("\n".join(lines) + "\n", args.output)
    elif args.format == "markdown":
        passed = sum(r.passed for r in results)
        out = [f"### {'✅' if ok else '❌'} playbook tests: {passed}/{len(results)} cases passed", ""]
        out += [f"- {p}" for p in problems]
        out += ["", "| Playbook | Case | Path | Result |", "|---|---|---|---|"]
        for r in results:
            path = " → ".join(rec["id"] for rec in r.records if rec["status"] in ("ok", "planned", "approved"))
            out.append(f"| `{r.playbook}` | {r.name} | {path[:160]} | {'✅' if r.passed else '❌ ' + '; '.join(r.problems)[:200]} |")
        _write("\n".join(out) + "\n", args.output)
    else:
        lines = []
        for r in results:
            lines.append(f"{'PASS' if r.passed else 'FAIL'}  {r.playbook:45} {r.name}")
            for p in r.problems:
                lines.append(f"        - {p}")
        for p in problems:
            lines.append(f"FAIL  library contract: {p}")
        lines.append(f"\n{sum(r.passed for r in results)}/{len(results)} cases passed, "
                     f"{len(problems)} contract problem(s)")
        _write("\n".join(lines) + "\n", args.output)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli.playbooks", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("test")
    p.add_argument("--format", choices=["text", "json", "markdown", "junit"], default="text")
    p.add_argument("--output")
    p.add_argument("--playbook")
    sub.add_parser("lint")
    p = sub.add_parser("graph")
    p.add_argument("playbook")
    sub.add_parser("actions")
    args = parser.parse_args(argv)

    if args.cmd == "test":
        return asyncio.run(_test(args))
    if args.cmd == "lint":
        problems = lint_library()
        for prob in problems:
            print(f"FAIL  {prob}")
        print(f"{len(load_library())} playbooks, {len(problems)} problem(s)")
        return 1 if problems else 0
    if args.cmd == "graph":
        specs = {s.id: s for s in load_library()}
        if args.playbook not in specs:
            print(f"unknown playbook {args.playbook!r}", file=sys.stderr)
            return 2
        print(mermaid(specs[args.playbook].steps, specs[args.playbook].name))
        return 0
    from app.services.soar.actions import REGISTRY, load_all

    load_all()
    for name, spec in sorted(REGISTRY.items()):
        flag = " (provider template)" if spec.template else ""
        print(f"{name:40} {spec.provider:12} {spec.side_effects:9} {spec.risk:7} {spec.title}{flag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
