"""
Replay demo attack scenarios against any SiemLess over its HTTP API.

    python -m app.cli.demo list
    python -m app.cli.demo run cloud-account-takeover --url http://localhost:8000 --token <token>
    python -m app.cli.demo run kubernetes-breakout --url ... --token ... --pause 2 --followups

The token needs scope ``ingest`` (events only) or ``full``. With a ``full``
token the command also checks which detections fired and, with
``--followups``, opens the case and files the scripted triage draft and
containment proposals the demo instance creates.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import secrets
import sys
import time
from datetime import datetime, timezone

# Offline tooling: importing app modules instantiates Settings, which refuses
# to load without an admin password and a non-default secret.
os.environ.setdefault("DEBUG", "true")
os.environ.setdefault("ADMIN_PASSWORD", "offline-cli-" + secrets.token_hex(8))
os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))

import httpx  # noqa: E402

from app.services.demo.scenarios import load_scenarios, plan, render, resolve_vars  # noqa: E402

SCRIPTED = "[Scripted demo agent — canned text, not an LLM] "


def cmd_list(_args) -> int:
    for sc in load_scenarios().values():
        print(f"{sc.id:28} {sc.kind:10} {len(sc.steps):2} steps  expects: {', '.join(sc.expects)}")
        print(f"{'':28} {sc.description.strip()[:110]}")
    return 0


def _client(args) -> httpx.Client:
    return httpx.Client(base_url=args.url.rstrip("/") + "/api/v1", timeout=30,
                        headers={"Authorization": f"Bearer {args.token}"})


def cmd_run(args) -> int:
    scenarios = load_scenarios()
    if args.scenario not in scenarios:
        print(f"unknown scenario {args.scenario!r}; have: {', '.join(sorted(scenarios))}", file=sys.stderr)
        return 2
    sc = scenarios[args.scenario]
    variables = resolve_vars(sc.vars, random.Random(args.seed))
    events = plan(sc, variables=variables, pause=args.pause)
    http = _client(args)
    event_ids: list[str] = []
    last_step = -1
    for ev in events:
        if ev.pause:
            time.sleep(ev.pause)
        if ev.step != last_step:
            print(f"[{ev.step + 1}/{len(sc.steps)}] {ev.title}")
            last_step = ev.step
        raw = json.dumps(ev.record) if isinstance(ev.record, dict) else ev.record
        r = http.post("/ingest/raw", json={"raw_log": raw, "log_source": ev.log_source})
        if r.status_code >= 400:
            print(f"  ingest failed: {r.status_code} {r.text[:200]}", file=sys.stderr)
            return 1
        event_ids.append(r.json().get("id"))
    print(f"sent {len(events)} events")

    # Which detections fired? Needs a token that can read alerts and rules.
    time.sleep(1)
    rules = http.get("/rules")
    if rules.status_code != 200:
        print("token cannot read alerts; skipping verification")
        return 0
    uid_by_id = {r["id"]: r.get("rule_uid") for r in rules.json()["items"]}
    alerts = http.get("/alerts", params={"page_size": 100}).json()["items"]
    ids = set(event_ids)
    fired = {}
    for a in alerts:
        uid = uid_by_id.get(a.get("rule_id"))
        if uid and uid not in fired and ids & set(a.get("event_ids") or []):
            fired[uid] = a
    for uid in sc.expects:
        print(f"  {'FIRED  ' if uid in fired else 'MISSING'} {uid}")
    for uid in sorted(set(fired) - set(sc.expects)):
        print(f"  extra   {uid}")

    if args.followups:
        now = datetime.now(timezone.utc)
        for hook in sc.after:
            alert = fired.get(hook.get("rule", ""))
            if alert is None:
                continue
            ctx = {**variables, "alert_title": alert["title"]}
            if hook["action"] == "open_case":
                body = {"title": render(hook.get("title"), ctx, now)} if hook.get("title") else {}
                r = http.post(f"/cases/from-alert/{alert['id']}", json=body)
                print(f"  case: {r.status_code} {r.json().get('case_id', r.text[:120])}")
            elif hook["action"] == "triage_draft":
                evidence = [{"type": "alert", "ref": alert["id"], "note": alert["title"]}]
                evidence += [{"type": "alert", "ref": fired[u]["id"], "note": fired[u]["title"]}
                             for u in hook.get("cite_rules") or [] if u in fired]
                r = http.post("/agent/triage", json={
                    "alert_id": alert["id"], "summary": SCRIPTED + render(hook["summary"], ctx, now).strip(),
                    "verdict": hook.get("verdict", "needs_review"), "confidence": hook.get("confidence", 0.5),
                    "evidence": evidence, "recommended_actions": render(hook.get("recommended_actions"), ctx, now),
                })
                print(f"  triage draft: {r.status_code}")
            elif hook["action"] == "propose":
                r = http.post("/agent/actions", json={
                    "action": hook["containment"], "target": render(hook["target"], ctx, now),
                    "alert_id": alert["id"],
                    "justification": SCRIPTED + render(hook["justification"], ctx, now).strip(),
                    "evidence": [{"type": "alert", "ref": alert["id"]}],
                })
                print(f"  proposal {hook['containment']}: {r.status_code}")
    return 0 if all(uid in fired for uid in sc.expects) else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.cli.demo", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list scenarios").set_defaults(func=cmd_list)
    r = sub.add_parser("run", help="replay a scenario over the API")
    r.add_argument("scenario")
    r.add_argument("--url", default=os.environ.get("SIEMLESS_URL", "http://localhost:8000"))
    r.add_argument("--token", default=os.environ.get("SIEMLESS_TOKEN"), required="SIEMLESS_TOKEN" not in os.environ)
    r.add_argument("--pause", type=float, default=0.0, help="seconds between steps (0 = as fast as possible)")
    r.add_argument("--seed", type=int, default=None, help="pick the same attacker/victim every time")
    r.add_argument("--followups", action="store_true",
                   help="also open the case and file the scripted triage draft and proposals")
    r.set_defaults(func=cmd_run)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
