"""
Prometheus metrics for SiemLess itself: is it ingesting, is it keeping up, is
it failing. Exposed at ``GET /metrics`` (bearer ``METRICS_TOKEN`` when set).

With several uvicorn workers set ``PROMETHEUS_MULTIPROC_DIR`` to an empty,
writable directory so every worker's samples are aggregated.
"""
from __future__ import annotations

import os
import time

from prometheus_client import (CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram,
                               generate_latest, multiprocess)

_MULTIPROC = bool(os.environ.get("PROMETHEUS_MULTIPROC_DIR"))

EVENTS_INGESTED = Counter("siemless_events_ingested_total", "Events stored", ["log_type"])
INGEST_ERRORS = Counter("siemless_ingest_errors_total", "Events that failed to store")
INGEST_BATCH_SECONDS = Histogram(
    "siemless_ingest_batch_seconds", "Time to enrich, store and correlate one batch",
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30))
INGEST_BATCH_SIZE = Histogram("siemless_ingest_batch_events", "Events per stored batch",
                              buckets=(1, 10, 50, 100, 200, 500, 1000))
LAST_EVENT_TS = Gauge("siemless_last_event_received_timestamp_seconds",
                      "Unix time the most recent event was stored", multiprocess_mode="max")
ALERTS_CREATED = Counter("siemless_alerts_total", "Alerts created or re-fired (dedup)", ["severity", "kind"])
CORRELATION_ERRORS = Counter("siemless_correlation_errors_total", "Rule evaluation errors")
OUTBOX_DELIVERIES = Counter(
    "siemless_outbox_deliveries_total", "Durable post-commit work delivered or failed", ["kind", "result"]
)
PLAYBOOK_RUNS = Counter("siemless_playbook_runs_total", "Playbook runs finished", ["status", "mode"])
CLICKHOUSE_ROWS = Counter("siemless_clickhouse_rows_total", "Event rows sent to ClickHouse", ["result"])
AI_TOKENS = Counter("siemless_ai_tokens_total", "LLM tokens used", ["feature"])
HTTP_REQUESTS = Histogram(
    "siemless_http_request_duration_seconds", "API request latency", ["method", "route", "status"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10))


def observe_batch(events: list, started: float) -> None:
    INGEST_BATCH_SECONDS.observe(time.perf_counter() - started)
    INGEST_BATCH_SIZE.observe(len(events))
    for ev in events:
        EVENTS_INGESTED.labels(log_type=(getattr(ev, "log_type", None) or "generic")[:50]).inc()
    if events:
        LAST_EVENT_TS.set(time.time())


def render() -> tuple[bytes, str]:
    if _MULTIPROC:
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
        return generate_latest(registry), CONTENT_TYPE_LATEST
    return generate_latest(), CONTENT_TYPE_LATEST
