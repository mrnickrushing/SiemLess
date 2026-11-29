"""
Search / hunting latency benchmark against a running SiemLess.

    python scripts/bench_search.py --url http://localhost:8000 --password '<admin password>' --runs 30

Runs each representative analyst query --runs times (after one warm-up) and
prints p50/p95/max latency in ms, plus how many rows matched. Use it on a
database with realistic volume (docs/performance.md describes the setup).
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
from datetime import datetime, timedelta, timezone

import httpx

PIPE_QUERIES = {
    "brute-force hunt, 24h (filter | stats | where | sort | head)":
        "category:authentication action:failed earliest=-24h"
        " | stats count() as fails, dc(user) as users by source_ip | where fails >= 5 | sort -fails | head 10",
    "timechart by severity, 7d": "earliest=-7d | timechart span=1h count() by severity",
    "rare users per host, 24h": "earliest=-24h | stats dc(user) as users by hostname | sort -users | head 20",
}


def _pct(values: list[float], p: float) -> float:
    values = sorted(values)
    k = max(0, min(len(values) - 1, round(p / 100 * (len(values) - 1))))
    return values[k]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    now = datetime.now(timezone.utc)
    searches = {
        "structured search, 24h (severity:high)": ("/api/v1/search", {
            "q": "severity:high", "start_time": (now - timedelta(hours=24)).isoformat(), "page_size": 50}),
        "full-text search, 7d": ("/api/v1/search", {
            "q": "user42", "start_time": (now - timedelta(days=7)).isoformat(), "page_size": 50}),
        **{name: ("/api/v1/search/query", {"q": q}) for name, q in PIPE_QUERIES.items()},
        "alert queue (open alerts, page 1)": ("/api/v1/alerts", {"status": "open", "page_size": 50}),
    }

    with httpx.Client(base_url=a.url, timeout=120) as c:
        r = c.post("/api/v1/auth/login", json={"username": a.user, "password": a.password})
        r.raise_for_status()
        # The session cookie is Secure; send it as a bearer token so plain-http test setups work too.
        c.headers["Authorization"] = f"Bearer {r.cookies.get('access_token')}"
        c.cookies.clear()
        results = {}
        for name, (path, params) in searches.items():
            c.get(path, params=params).raise_for_status()  # warm-up
            times, rows = [], None
            for _ in range(a.runs):
                t = time.perf_counter()
                r = c.get(path, params=params)
                times.append((time.perf_counter() - t) * 1000)
                r.raise_for_status()
                body = r.json()
                rows = body.get("total", len(body.get("rows", body.get("items", []))))
            results[name] = {"p50_ms": round(statistics.median(times), 1), "p95_ms": round(_pct(times, 95), 1),
                             "max_ms": round(max(times), 1), "rows": rows}
            print(f"{name:62s} p50 {results[name]['p50_ms']:8.1f}  p95 {results[name]['p95_ms']:8.1f}"
                  f"  max {results[name]['max_ms']:8.1f}  rows {rows}")
    if a.json:
        print(json.dumps(results))


if __name__ == "__main__":
    main()
