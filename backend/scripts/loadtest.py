"""
SiemLess ingest load test.

Generates a realistic mix of events — syslog SSH/sudo/firewall/web lines and
CloudTrail / Okta / Entra ID / Kubernetes audit records taken from
backend/detections/samples, with randomised IPs, users and ports so
correlation rules actually see repeat offenders — and measures what the API
accepts.

    python scripts/loadtest.py --url http://localhost:8000 --password '<admin password>' \
        --mode file --batch 200 --concurrency 8 --duration 30

Modes
  raw    one log line per POST /ingest/raw           (worst case: one HTTP request per event)
  file   --batch lines per POST /ingest/file          (log shippers / bulk upload)
  batch  --batch structured events per POST /ingest/batch

Closed loop by default (each worker sends its next request as soon as the
previous one returns). ``--rate`` switches to an open-loop schedule that
aims for that many events/s across all workers and reports how far behind it fell.

Output: accepted events/s, request latency p50/p95/p99 (and per-event latency
for batched modes), alerts created during the run, error counts. ``--json``
prints a machine-readable result line as well.
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import json
import random
import statistics
import time
from pathlib import Path

import httpx

SAMPLES = Path(__file__).resolve().parents[1] / "detections" / "samples"

USERS = [f"user{i}" for i in range(40)] + ["root", "admin", "deploy", "alice", "bob"]
ATTACKERS = [f"203.0.113.{i}" for i in range(1, 30)]
INTERNAL = [f"10.0.{i}.{j}" for i in range(4) for j in range(1, 40)]
HOSTS = [f"web{i:02d}" for i in range(12)] + ["bastion", "db01", "dc01"]


def _load(name: str):
    return json.loads((SAMPLES / name).read_text())


class EventFactory:
    """Produces raw log strings (syslog lines or JSON records)."""

    def __init__(self, seed: int = 7):
        self.rng = random.Random(seed)
        self.samples = {
            "cloudtrail": [_load("aws/console_login.json"), _load("aws/create_access_key.json"),
                           _load("aws/stop_logging.json"), _load("aws/root_describe_instances.json")],
            "okta": [_load("okta/session_start.json"), _load("okta/mfa_factor_deactivate.json")],
            "entra": [_load("entra/signin_graph.json"), _load("entra/signin_failed_monitor.json")],
            "k8s": [_load("k8s/pod_exec.json"), _load("k8s/list_secrets.json"),
                    _load("k8s/create_privileged_pod.json")],
        }
        # weights roughly like a small estate: mostly host/network noise
        self.kinds = (["ssh_fail"] * 14 + ["ssh_ok"] * 10 + ["firewall"] * 30 + ["web"] * 20
                      + ["sudo"] * 4 + ["cloudtrail"] * 8 + ["okta"] * 6 + ["entra"] * 4 + ["k8s"] * 4)

    def _ts(self) -> str:
        return time.strftime("%b %d %H:%M:%S", time.gmtime())

    def line(self) -> str:
        r = self.rng
        kind = r.choice(self.kinds)
        host = r.choice(HOSTS)
        if kind == "ssh_fail":
            ip = r.choice(ATTACKERS)
            return (f"{self._ts()} {host} sshd[{r.randint(1000, 9999)}]: Failed password for "
                    f"{r.choice(USERS)} from {ip} port {r.randint(1024, 65535)} ssh2")
        if kind == "ssh_ok":
            return (f"{self._ts()} {host} sshd[{r.randint(1000, 9999)}]: Accepted publickey for "
                    f"{r.choice(USERS)} from {r.choice(INTERNAL)} port {r.randint(1024, 65535)} ssh2")
        if kind == "firewall":
            src = r.choice(ATTACKERS + INTERNAL)
            return (f"{self._ts()} fw1 kernel: [1.0] IN=eth0 OUT= SRC={src} DST={r.choice(INTERNAL)} LEN=40 "
                    f"PROTO=TCP SPT={r.randint(1024, 65535)} DPT={r.choice([22, 80, 443, 3389, r.randint(1, 1024)])} "
                    f"WINDOW=1024 SYN {r.choice(['DROP', 'ACCEPT'])}")
        if kind == "web":
            code = r.choice([200] * 8 + [301, 401, 403, 404, 500])
            return (f'{self._ts()} {host} nginx: {r.choice(INTERNAL + ATTACKERS)} - - '
                    f'[15/Jan/2026:12:00:00 +0000] "GET /{r.choice(["", "login", "api/v1/items", "admin"])} HTTP/1.1" '
                    f'{code} {r.randint(100, 9000)} "-" "Mozilla/5.0"')
        if kind == "sudo":
            return (f"{self._ts()} {host} sudo: {r.choice(USERS)} : TTY=pts/0 ; PWD=/home ; "
                    f"USER={r.choice(['root', 'www-data'])} ; COMMAND=/usr/bin/systemctl status nginx")
        rec = copy.deepcopy(r.choice(self.samples[kind]))
        if kind == "cloudtrail":
            rec["sourceIPAddress"] = r.choice(ATTACKERS + INTERNAL)
            rec.setdefault("userIdentity", {})["userName"] = r.choice(USERS)
        elif kind == "okta":
            rec["client"]["ipAddress"] = r.choice(ATTACKERS + INTERNAL)
            rec["actor"]["alternateId"] = f"{r.choice(USERS)}@example.com"
        elif kind == "entra":
            target = rec.get("properties", rec)
            target["userPrincipalName"] = f"{r.choice(USERS)}@contoso.example"
            target["ipAddress"] = r.choice(ATTACKERS + INTERNAL)
        elif kind == "k8s":
            rec["user"]["username"] = r.choice(["dev-alice", "dev-bob", "ci-bot"])
        return json.dumps(rec, separators=(",", ":"))

    def structured(self) -> dict:
        r = self.rng
        failed = r.random() < 0.3
        return {
            "source_ip": r.choice(ATTACKERS if failed else INTERNAL),
            "destination_ip": r.choice(INTERNAL),
            "destination_port": r.choice([22, 443, 3389]),
            "hostname": r.choice(HOSTS),
            "log_type": "ssh",
            "category": "authentication",
            "action": "failed" if failed else "success",
            "user": r.choice(USERS),
            "severity": "medium" if failed else "low",
            "message": "synthetic structured event",
        }


def pct(values: list[float], p: float) -> float:
    if not values:
        return float("nan")
    values = sorted(values)
    k = min(len(values) - 1, max(0, int(round(p / 100.0 * (len(values) - 1)))))
    return values[k]


async def alert_total(client: httpx.AsyncClient, headers: dict) -> int:
    r = await client.get("/api/v1/alerts", params={"page_size": 1}, headers=headers)
    r.raise_for_status()
    return int(r.json().get("total", 0))


async def run(args) -> dict:
    factory = EventFactory(args.seed)
    limits = httpx.Limits(max_connections=args.concurrency * 2, max_keepalive_connections=args.concurrency * 2)
    async with httpx.AsyncClient(base_url=args.url, timeout=120, limits=limits) as client:
        if args.token:
            headers = {"Authorization": f"Bearer {args.token}"}
        else:
            r = await client.post("/api/v1/auth/login", json={"username": args.user, "password": args.password})
            r.raise_for_status()
            headers = {"Authorization": f"Bearer {r.cookies.get('access_token')}"}
        alerts_before = await alert_total(client, headers)

        latencies: list[float] = []
        accepted = 0
        sent = 0
        errors: dict[str, int] = {}
        per_request = 1 if args.mode == "raw" else args.batch
        deadline = time.perf_counter() + args.duration
        start = time.perf_counter()
        interval = (per_request * args.concurrency / args.rate) if args.rate else 0.0
        lag: list[float] = []

        async def send_one() -> None:
            nonlocal accepted, sent
            if args.mode == "raw":
                req = client.post("/api/v1/ingest/raw", headers=headers,
                                  json={"raw_log": factory.line(), "log_source": "loadtest"})
            elif args.mode == "file":
                body = "\n".join(factory.line() for _ in range(per_request)) + "\n"
                req = client.post("/api/v1/ingest/file", headers=headers,
                                  files={"file": ("load.log", body.encode(), "text/plain")},
                                  data={"log_source": "loadtest"})
            else:
                req = client.post("/api/v1/ingest/batch", headers=headers,
                                  json={"events": [factory.structured() for _ in range(per_request)]})
            t0 = time.perf_counter()
            try:
                resp = await req
                dt = time.perf_counter() - t0
                sent += per_request
                if resp.status_code >= 400:
                    errors[str(resp.status_code)] = errors.get(str(resp.status_code), 0) + 1
                    return
                latencies.append(dt)
                if args.mode == "raw":
                    accepted += 1
                else:
                    body = resp.json()
                    accepted += int(body.get("stored", 0))
                    if body.get("errors"):
                        errors["event_errors"] = errors.get("event_errors", 0) + int(body["errors"])
            except httpx.HTTPError as exc:
                errors[type(exc).__name__] = errors.get(type(exc).__name__, 0) + 1

        async def worker(i: int) -> None:
            next_at = start + (interval * i / max(1, args.concurrency))
            while time.perf_counter() < deadline:
                if interval:
                    now = time.perf_counter()
                    if now < next_at:
                        await asyncio.sleep(next_at - now)
                    else:
                        lag.append(now - next_at)
                    next_at += interval
                await send_one()

        await asyncio.gather(*(worker(i) for i in range(args.concurrency)))
        elapsed = time.perf_counter() - start
        await asyncio.sleep(1.0)  # let post-commit alert tasks land
        alerts_after = await alert_total(client, headers)

    result = {
        "mode": args.mode, "batch": per_request, "concurrency": args.concurrency,
        "duration_s": round(elapsed, 1), "sent_events": sent, "accepted_events": accepted,
        "events_per_s": round(accepted / elapsed, 1) if elapsed else 0.0,
        "requests": len(latencies),
        "latency_ms": {p: round(pct(latencies, q) * 1000, 1) for p, q in (("p50", 50), ("p95", 95), ("p99", 99))},
        "latency_ms_per_event_p50": round(pct(latencies, 50) * 1000 / per_request, 2) if latencies else None,
        "alerts_created": alerts_after - alerts_before,
        "errors": errors,
        "target_rate": args.rate,
        "schedule_lag_ms_p95": round(pct(lag, 95) * 1000, 1) if lag else None,
    }
    return result


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default="http://localhost:8000")
    p.add_argument("--user", default="admin")
    p.add_argument("--password", default=None)
    p.add_argument("--token", default=None, help="API token instead of user/password")
    p.add_argument("--mode", choices=["raw", "file", "batch"], default="file")
    p.add_argument("--batch", type=int, default=200, help="events per request (file/batch modes)")
    p.add_argument("--concurrency", type=int, default=8)
    p.add_argument("--duration", type=float, default=30.0, help="seconds")
    p.add_argument("--rate", type=float, default=0.0, help="target events/s (0 = closed loop, as fast as possible)")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    if not args.token and not args.password:
        p.error("--password or --token is required")
    res = asyncio.run(run(args))
    lat = res["latency_ms"]
    print(f"{res['mode']:5} batch={res['batch']:<4} conc={res['concurrency']:<3} "
          f"{res['events_per_s']:>8} ev/s  p50={lat['p50']}ms p95={lat['p95']}ms p99={lat['p99']}ms  "
          f"accepted={res['accepted_events']} alerts+={res['alerts_created']} errors={res['errors'] or 0}")
    if args.json:
        print(json.dumps(res))


if __name__ == "__main__":
    main()
