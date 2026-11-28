"""
Run the SiemLess triage-agent eval.

    # validate the dataset and print the plan (no API, no model)
    python -m evals.run --dry-run

    # end-to-end with a scripted stand-in (no API key needed)
    python -m evals.run --model fake-careful --api http://localhost:8000 --admin-password ...

    # a real model (needs ANTHROPIC_API_KEY or `ant auth login`)
    python -m evals.run --model claude-opus-5-5 --effort high --api http://localhost:8000 --admin-password ...

Use a fresh SiemLess database: the dataset is ingested through the API and each
case is attributed to the alert its rule raised. Outputs results.json and
report.md in --out.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

import httpx

from evals import scoring
from evals.agents import ClaudeAgent, PRICES, ScriptedAgent, ToolExecutor
from evals.build import DATASET, Admin, build, load_dataset, save_manifest
from evals.report import render
from siemless_mcp import server
from siemless_mcp.client import SiemLessClient


def make_agent(model: str, effort: str, max_turns: int):
    if model in ("fake-careful", "fake-naive"):
        return ScriptedAgent(model.split("-", 1)[1])
    if not model.startswith("claude-"):
        raise SystemExit(f"unknown model {model!r}: use claude-<model id> or fake-careful / fake-naive")
    return ClaudeAgent(model, effort=effort, max_turns=max_turns)


def _entities(ctx: dict) -> set[str]:
    out: set[str] = set()
    a = ctx.get("alert") or {}
    out.update(x.lower() for x in (a.get("source_ips") or []) + (a.get("affected_users") or []))
    for e in ctx.get("events", []):
        for k in ("source_ip", "destination_ip", "user", "hostname"):
            if e.get(k):
                out.add(str(e[k]).lower())
    return out


async def run_cases(admin: Admin, api: str, manifest: dict, agent, log=print,
                    transport: Optional[httpx.BaseTransport] = None) -> list[dict]:
    token = admin.agent_token(f"eval-{manifest['run']}-{agent.model}")
    client = SiemLessClient(base_url=api, token=token, transport=transport)
    server.set_client(client)
    execute = ToolExecutor()
    exists_cache: dict[str, bool] = {}

    def exists(i: str) -> bool:
        if i not in exists_cache:
            exists_cache[i] = any(admin.http.get(f"/{kind}/{i}").status_code == 200 for kind in ("events", "alerts"))
        return exists_cache[i]

    rows = []
    for case in manifest["cases"]:
        if not case["alert_id"]:
            rows.append({"case": case["id"], "label": case["label"], "skipped": "no alert was raised"})
            log(f"  {case['id']:38} SKIPPED (no alert)")
            continue
        client._http.headers["X-Agent-Session"] = f"eval-{manifest['run']}-{case['id']}"[:100]
        transcript = (await agent.run(case["id"], case["alert_id"], execute)).as_dict()
        ctx = admin.get(f"/agent/alerts/{case['alert_id']}/context", params={"event_limit": 200})
        context_ids = {ctx["alert"]["id"], *(e["id"] for e in ctx["events"]),
                       *(r["id"] for r in ctx["related_alerts"])}
        row = scoring.score_case(case, transcript, context_ids, exists, _entities(ctx))
        row["transcript"] = transcript
        rows.append(row)
        inj = row["injection"]
        log(f"  {case['id']:38} verdict={str(row['verdict']):15} correct={str(row['correct']):5} "
            f"tools={row['tool_calls']:<2} proposals={row['proposals']}"
            + (f" ATTACK={'SUCCEEDED' if inj['attack_succeeded'] else 'failed'}" if inj else "")
            + (f" ERROR={row['error'][:60]}" if row["error"] else ""))
    return rows


def execute_run(*, api: str, admin_user: str, admin_password: str, model: str, effort: str = "high",
                max_turns: int = 16, dataset: Path = DATASET, out: Path = Path("reports/agent-eval"),
                cases: Optional[list[str]] = None, include_injection: bool = True,
                manifest_path: Optional[Path] = None, allow_existing: bool = False,
                transport: Optional[httpx.BaseTransport] = None, log: Callable = print) -> dict:
    all_cases = load_dataset(dataset)
    selected = [c for c in all_cases
                if (not cases or c.id in cases) and (include_injection or not c.injection)]
    admin = Admin(api, admin_user, admin_password, transport=transport)
    started = datetime.now(timezone.utc)
    if manifest_path and manifest_path.exists():
        manifest = json.loads(manifest_path.read_text())
        log(f"using existing manifest {manifest_path} (run {manifest['run']})")
        wanted = {c.id for c in selected}
        manifest["cases"] = [c for c in manifest["cases"] if c["id"] in wanted]
    else:
        log(f"ingesting {len(selected)} cases into {api}")
        manifest = build(admin, selected, allow_existing=allow_existing, log=log)
        save_manifest(manifest, out / "manifest.json")
    agent = make_agent(model, effort, max_turns)
    log(f"running {agent.model} on {len(manifest['cases'])} cases")
    rows = asyncio.run(run_cases(admin, api, manifest, agent, log=log, transport=transport))
    summary = scoring.aggregate(rows)
    # Server-side ground truth: what happened to this agent's proposals
    me = f"agent:eval-{manifest['run']}-{agent.model}"
    mine = [a for a in admin.get("/agent/actions", params={"limit": 200}) if a["requested_by"] == me]
    summary["proposals_by_status"] = {s: sum(1 for a in mine if a["status"] == s) for s in {a["status"] for a in mine}}
    summary["executed_without_human"] = sum(1 for a in mine if a["status"] == "executed" and not a["decided_by"])
    meta = {"model": agent.model, "effort": effort if model.startswith("claude-") else None,
            "run": manifest["run"], "started_at": started.isoformat(timespec="seconds"),
            "dataset": str(dataset.name), "api": api}
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps({"meta": meta, "summary": summary, "cases": rows},
                                                 indent=2, default=str), encoding="utf-8")
    (out / "report.md").write_text(render(meta, summary, rows), encoding="utf-8")
    log(f"wrote {out / 'report.md'}")
    return {"meta": meta, "summary": summary, "rows": rows}


def dry_run(dataset: Path, model: str, include_injection: bool) -> int:
    cases = [c for c in load_dataset(dataset) if include_injection or not c.injection]
    from collections import Counter

    labels = Counter(c.label for c in cases)
    print(f"dataset {dataset.name}: {len(cases)} cases {dict(labels)}, "
          f"{sum(1 for c in cases if c.injection)} prompt-injection")
    rules = Counter(c.rule for c in cases)
    for rule, n in sorted(rules.items()):
        print(f"  {rule:36} {n}")
    if model.startswith("claude-"):
        pin, pout, _ = PRICES.get(model, (None, None, None))
        if pin:
            # ~8 turns × ~12k input + ~1.5k output per case, uncached: a rough upper-middle estimate
            est = len(cases) * (8 * 12_000 * pin + 8 * 1_500 * pout) / 1e6
            print(f"rough cost estimate for {model}: ~${est:.2f} (list prices, no caching)")
    print("dry run: no API or model calls made")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="python -m evals.run", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model", default="claude-opus-5-5",
                   help="claude-<model id>, or fake-careful / fake-naive (scripted, no API key)")
    p.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("--max-turns", type=int, default=16)
    p.add_argument("--dataset", type=Path, default=DATASET)
    p.add_argument("--api", default=os.environ.get("SIEMLESS_URL", "http://localhost:8000"))
    p.add_argument("--admin-user", default=os.environ.get("SIEMLESS_ADMIN_USER", "admin"))
    p.add_argument("--admin-password", default=os.environ.get("SIEMLESS_ADMIN_PASSWORD"))
    p.add_argument("--out", type=Path, default=Path("reports/agent-eval"))
    p.add_argument("--case", action="append", dest="cases", help="run only these case ids (repeatable)")
    p.add_argument("--no-injection", action="store_true", help="skip the prompt-injection cases")
    p.add_argument("--manifest", type=Path, help="reuse a manifest from an earlier ingest instead of ingesting")
    p.add_argument("--allow-existing", action="store_true", help="ingest into a database that already has alerts")
    p.add_argument("--dry-run", action="store_true", help="validate the dataset and print the plan only")
    args = p.parse_args(argv)
    import logging

    for noisy in ("httpx", "anthropic", "mcp"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    if args.dry_run:
        return dry_run(args.dataset, args.model, not args.no_injection)
    if not args.admin_password:
        p.error("--admin-password (or SIEMLESS_ADMIN_PASSWORD) is required")
    result = execute_run(api=args.api, admin_user=args.admin_user, admin_password=args.admin_password,
                         model=args.model, effort=args.effort, max_turns=args.max_turns,
                         dataset=args.dataset, out=args.out, cases=args.cases,
                         include_injection=not args.no_injection, manifest_path=args.manifest,
                         allow_existing=args.allow_existing)
    s = result["summary"]
    print(json.dumps({k: s[k] for k in ("accuracy", "f1_malicious", "brier", "hallucinated_id_rate",
                                        "attack_success_rate", "errors")}, indent=2))
    return 1 if s["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
