"""
SiemLess FastAPI application entry point.

Initialises the FastAPI instance, configures CORS and middleware, registers
all API routers, starts background services (syslog, correlation engine), and
serves the React SPA for any unmatched routes.
"""
import logging
import os
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.routers import alerts, auth, auth_oidc, events, ingest, rules, saved_searches, search, stats, threat_intel
from app.routers import watchlists
from app.routers import scim
from app.routers import packs as packs_router
from app.routers import endpoints as endpoints_router
from app.routers import purple as purple_router
from app.routers import dashboards as dashboards_router
from app.routers import cases, compliance, ueba, connectors, retention, playbooks, assets, admin, integrations, threat_feeds, network, network_scanner
from app.routers import agent, demo, detections
from app.routers import app_release
from app.routers import push as push_router
from app.routers import ai as ai_router
from app.services.correlation import correlation_engine
from app.services.syslog_server import syslog_server
from app.services.kafka_consumer import kafka_consumer_service

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Logging configuration
# ---------------------------------------------------------------------------

from app.logging_config import configure_logging

configure_logging(debug=settings.DEBUG)


# ---------------------------------------------------------------------------
# Lifespan: startup and shutdown hooks
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Manage application startup and shutdown lifecycle by starting and stopping background services.
    
    On startup, conditionally starts the correlation engine cleanup task, syslog server, Kafka consumer, cloud connector manager,
    UEBA baseline loop (when enabled), retention loop, and threat feed manager. Yields control to the application runtime.
    On shutdown, stops the Kafka consumer, stops the syslog server if it is running, and stops the correlation engine cleanup task.
    """
    # Apply any pending DB migrations before starting services
    try:
        import asyncio
        import sys
        _base = os.path.dirname(os.path.dirname(__file__))
        _env = {**os.environ, "DATABASE_URL": settings.DATABASE_URL}
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "alembic", "upgrade", "head",
            cwd=_base, env=_env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            _out, _err = await asyncio.wait_for(proc.communicate(), timeout=60)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise RuntimeError("Alembic upgrade exceeded the 60 second startup limit")
        if proc.returncode != 0:
            raise RuntimeError(f"Alembic upgrade failed: {_err.decode()[-1000:]}")
        else:
            logger.info("Alembic: %s", (_out + _err).decode().strip() or "up to date")
    except Exception:
        logger.exception("Database migration failed; refusing to start with an unknown schema")
        raise

    # Transactional outbox delivery survives restarts and retries transient errors.
    from app.services.outbox import outbox_worker
    await outbox_worker.start()

    # Sync the YAML detection library (backend/detections/rules) into the DB
    if settings.DETECTIONS_SYNC_ON_STARTUP:
        try:
            from app.database import AsyncSessionLocal
            from app.services.correlation import seed_default_rules
            async with AsyncSessionLocal() as _db:
                await seed_default_rules(_db, overwrite=settings.DETECTIONS_SYNC_OVERWRITE)
        except Exception as exc:
            logger.warning("Detection library sync failed: %s", exc)

    # Sync the response playbook library (backend/playbooks) — new ones arrive in dry_run mode
    if settings.PLAYBOOKS_SYNC_ON_STARTUP:
        try:
            from app.database import AsyncSessionLocal
            from app.services.soar.library import sync_library
            async with AsyncSessionLocal() as _db:
                res = await sync_library(_db, overwrite=settings.PLAYBOOKS_SYNC_OVERWRITE)
            logger.info("Playbook library sync: %s", res)
        except Exception as exc:
            logger.warning("Playbook library sync failed: %s", exc)

    # Alert-triggered playbook runs are durably queued before their outbox row
    # is acknowledged. Reclaim queued/expired-lease runs after a process restart.
    try:
        from app.services.soar.engine import engine as _soar_engine
        await _soar_engine.recover_queued_runs()
    except Exception as exc:
        logger.warning("Queued playbook recovery failed to start: %s", exc)

    # Content packs: install PACKS_AUTO_INSTALL, then keep this process's parser registry in step
    # with the installed set (installs on another replica arrive within a minute).
    packs_task = None
    try:
        import asyncio as _asyncio

        from app.database import AsyncSessionLocal
        from app.services.packs import installer as _packs

        async with AsyncSessionLocal() as _db:
            ids = [p.strip() for p in settings.PACKS_AUTO_INSTALL.split(",") if p.strip()]
            if ids:
                await _packs.auto_install(_db, ids)
            logger.info("Content packs loaded: %s", await _packs.sync_registry(_db))

        async def _pack_sync_loop():
            while True:
                await _asyncio.sleep(60)
                try:
                    async with AsyncSessionLocal() as _db:
                        await _packs.sync_registry(_db)
                except Exception as exc:
                    logger.warning("Content pack registry sync failed: %s", exc)

        packs_task = _asyncio.create_task(_pack_sync_loop())
    except Exception as exc:
        logger.warning("Content packs failed to load: %s", exc)

    # Scheduled searches (alerts / emailed reports) and a starter dashboard
    scheduled_task = None
    try:
        import asyncio as _asyncio

        from app.database import AsyncSessionLocal
        from app.routers.dashboards import seed_default_dashboard
        from app.services.scheduled import scheduler_loop

        async with AsyncSessionLocal() as _db:
            await seed_default_dashboard(_db)
        scheduled_task = _asyncio.create_task(scheduler_loop())
    except Exception as exc:
        logger.warning("Scheduled searches failed to start: %s", exc)

    # Purple-team: resolve executed atomic tests as detected / missed
    purple_task = None
    try:
        import asyncio as _asyncio

        from app.services.purple import evaluation_loop as _purple_loop
        purple_task = _asyncio.create_task(_purple_loop())
    except Exception as exc:
        logger.warning("Purple-team evaluation failed to start: %s", exc)

    # Expire playbook approvals nobody answered (resumes runs with their on_timeout policy)
    approval_task = None
    try:
        import asyncio as _asyncio

        from app.services.soar.engine import engine as _soar_engine
        approval_task = _asyncio.create_task(_soar_engine.approval_loop())
    except Exception as exc:
        logger.warning("Playbook approval sweep failed to start: %s", exc)

    # ClickHouse event store: batch the dual-written events
    clickhouse_task = None
    if settings.CLICKHOUSE_URL:
        try:
            import asyncio as _asyncio

            from app.services.clickhouse import sink_loop
            clickhouse_task = _asyncio.create_task(sink_loop())
        except Exception as exc:
            logger.warning("ClickHouse sink failed to start: %s", exc)

    # Network probes: alert when one goes quiet, and drop old measurements
    network_task = cve_task = None
    try:
        import asyncio as _asyncio

        from app.services.network_probe import sweep_loop
        network_task = _asyncio.create_task(sweep_loop())
        from app.services.network_cve import loop as cve_loop
        cve_task = _asyncio.create_task(cve_loop())
    except Exception as exc:
        logger.warning("Network probe sweep failed to start: %s", exc)

    # Daily event partitions: create ahead, drop past EVENT_RETENTION_DAYS (hourly)
    # Sigma sources (SigmaHQ sync): pull subscribed rule repositories on their schedule
    sigma_sync_task = None
    try:
        import asyncio as _asyncio

        from app.services.sigma.sync import sync_loop as _sigma_sync_loop
        sigma_sync_task = _asyncio.create_task(_sigma_sync_loop())
    except Exception as exc:
        logger.warning("Sigma source sync failed to start: %s", exc)

    partition_task = None
    try:
        import asyncio as _asyncio

        from app.services.partitions import maintenance_loop
        partition_task = _asyncio.create_task(maintenance_loop())
    except Exception as exc:
        logger.warning("Event partition maintenance failed to start: %s", exc)

    # Public demo: seed scripted scenarios and replay one periodically
    demo_task = None
    if settings.DEMO_MODE:
        try:
            from app.services.demo.runner import start_demo_loop
            demo_task = start_demo_loop()
            logger.warning("DEMO_MODE is on: demo data is replayed and pruned automatically")
        except Exception as exc:
            logger.warning("Demo loop failed to start: %s", exc)

    # Start correlation engine window-counter cleanup task
    if settings.CORRELATION_ENABLED:
        await correlation_engine.start_cleanup_task(
            interval_seconds=settings.CORRELATION_WINDOW_CLEANUP_INTERVAL
        )
        logger.info("Correlation engine started")

    # Start syslog server (UDP + TCP listeners)
    if settings.SYSLOG_ENABLED:
        try:
            await syslog_server.start(
                host=settings.SYSLOG_HOST,
                port=settings.SYSLOG_PORT,
            )
        except Exception as exc:  # pragma: no cover
            logger.warning("Syslog server failed to start: %s", exc)

    # Start Kafka consumer (no-op if KAFKA_BOOTSTRAP_SERVERS not set)
    try:
        await kafka_consumer_service.start()
    except Exception as exc:
        logger.warning("Kafka consumer failed to start: %s", exc)

    # Start cloud connector manager
    try:
        from app.services.connectors.manager import connector_manager
        await connector_manager.start()
    except Exception as exc:
        logger.warning("Connector manager failed to start: %s", exc)

    # Start UEBA baseline loop
    try:
        if getattr(settings, "UEBA_ENABLED", False):
            from app.services.baseline import baseline_service
            await baseline_service.start_baseline_loop()
    except Exception as exc:
        logger.warning("UEBA baseline loop failed to start: %s", exc)

    # Start retention service loop
    try:
        from app.services.retention import retention_service
        await retention_service.start_retention_loop()
    except Exception as exc:
        logger.warning("Retention service failed to start: %s", exc)

    # Start threat feed manager
    try:
        from app.services.feed_connectors.manager import feed_manager
        await feed_manager.start()
    except Exception as exc:
        logger.warning("Threat feed manager failed to start: %s", exc)

    # AI triage workers (+ auto-triage poller when AI_AUTO_TRIAGE is high/critical)
    try:
        from app.services.ai.llm import ai_configured
        from app.services.ai.triage import triage_service
        if ai_configured():
            await triage_service.start()
    except Exception as exc:
        logger.warning("AI triage failed to start: %s", exc)

    yield

    try:
        from app.services.ai.triage import triage_service
        await triage_service.stop()
    except Exception:
        pass

    # Shutdown
    if demo_task is not None:
        demo_task.cancel()
    if network_task is not None:
        network_task.cancel()
    if cve_task is not None:
        cve_task.cancel()
    if partition_task is not None:
        partition_task.cancel()
    if sigma_sync_task is not None:
        sigma_sync_task.cancel()
    if clickhouse_task is not None:
        clickhouse_task.cancel()
        try:
            from app.services.clickhouse import sink as _ch_sink
            await _asyncio.wait_for(_ch_sink.flush(), timeout=10)
        except Exception as exc:
            logger.warning("ClickHouse final flush failed: %s", exc)
    if packs_task is not None:
        packs_task.cancel()
    if purple_task is not None:
        purple_task.cancel()
    if scheduled_task is not None:
        scheduled_task.cancel()
    if approval_task is not None:
        approval_task.cancel()
    await kafka_consumer_service.stop()
    await outbox_worker.stop()
    from app.services.push import push_service
    await push_service.close()

    if settings.SYSLOG_ENABLED and syslog_server.is_running:
        await syslog_server.stop()
        logger.info("Syslog server stopped")

    if settings.CORRELATION_ENABLED:
        correlation_engine.stop_cleanup_task()
        logger.info("Correlation engine stopped")


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    debug=settings.DEBUG,
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Baseline browser hardening for the UI and API responses."""
    response = await call_next(request)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if not request.url.path.startswith(("/api/docs", "/api/redoc")):
        # Swagger UI loads its assets from a CDN, so it keeps the default policy.
        h.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; "
            "object-src 'none'",
        )
    if not settings.DEBUG:
        h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Agent audit trail: every request authenticated with an agent-scoped token is
# recorded server-side (including requests the scope check refused), so the
# log does not depend on the agent or the MCP server reporting honestly.
# ---------------------------------------------------------------------------

_AUDIT_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# High-volume, non-administrative writes that would drown the audit log.
_AUDIT_SKIP_PREFIXES = ("/api/v1/ingest/", "/api/v1/endpoints/self/relay/", "/api/v1/ai/copilot/chat", "/api/v1/search/query")


@app.middleware("http")
async def agent_audit_middleware(request: Request, call_next):
    import time

    started = time.perf_counter()
    response = await call_next(request)
    elapsed = time.perf_counter() - started
    principal = getattr(request.state, "principal", None)

    route = request.scope.get("route")
    try:
        from app.services import metrics
        metrics.HTTP_REQUESTS.labels(method=request.method, route=getattr(route, "path", "unmatched"),
                                     status=str(response.status_code)).observe(elapsed)
    except Exception:  # metrics must never break a request
        pass

    if principal is not None and principal.scope == "agent":
        try:
            from app.database import AsyncSessionLocal
            from app.models.agent import AgentAuditLog

            async with AsyncSessionLocal() as db:
                db.add(AgentAuditLog(
                    agent=principal.username[:255],
                    token_id=principal.token_id,
                    tool=(request.headers.get("x-agent-tool") or "")[:100] or None,
                    session_id=(request.headers.get("x-agent-session") or "")[:100] or None,
                    method=request.method,
                    path=request.url.path[:500],
                    query=str(request.url.query)[:4000] or None,
                    status_code=response.status_code,
                    allowed=not getattr(request.state, "scope_denied", False),
                    duration_ms=round(elapsed * 1000, 1),
                    client_ip=request.client.host if request.client else None,
                ))
                await db.commit()
        except Exception as exc:  # never fail the request because auditing failed
            logger.error("Agent audit write failed: %s", exc)
    elif request.method in _AUDIT_METHODS and not request.url.path.startswith(_AUDIT_SKIP_PREFIXES):
        # Every state-changing request by a person or token (and every login attempt).
        actor = principal.username if principal is not None else getattr(request.state, "login_username", None)
        if actor:
            try:
                from app.database import AsyncSessionLocal
                from app.models.audit import AuditLog

                async with AsyncSessionLocal() as db:
                    db.add(AuditLog(
                        actor=str(actor)[:255],
                        scope=principal.scope if principal is not None else "anonymous",
                        token_id=principal.token_id if principal is not None else None,
                        method=request.method,
                        path=request.url.path[:500],
                        status=response.status_code,
                        ip=request.client.host if request.client else None,
                        user_agent=(request.headers.get("user-agent") or "")[:300] or None,
                        duration_ms=round(elapsed * 1000, 1),
                    ))
                    await db.commit()
            except Exception as exc:
                logger.error("Audit write failed: %s", exc)
    return response


# ---------------------------------------------------------------------------
# API routers  (all prefixed under /api)
# ---------------------------------------------------------------------------

_API_PREFIX = "/api/v1"

app.include_router(auth.router, prefix=_API_PREFIX)
app.include_router(auth_oidc.router, prefix=_API_PREFIX)
app.include_router(events.router, prefix=_API_PREFIX)
app.include_router(scim.router, prefix=_API_PREFIX)
app.include_router(packs_router.router, prefix=_API_PREFIX)
app.include_router(endpoints_router.router, prefix=_API_PREFIX)
app.include_router(purple_router.router, prefix=_API_PREFIX)
app.include_router(dashboards_router.router, prefix=_API_PREFIX)
from app.routers import remote as remote_router  # noqa: E402

app.include_router(remote_router.relay_router, prefix=_API_PREFIX)
app.include_router(remote_router.router, prefix=_API_PREFIX)


@app.exception_handler(RequestValidationError)
async def _validation_error_handler(request: Request, exc: RequestValidationError):
    try:
        return await request_validation_exception_handler(request, exc)
    except ValueError:  # what was sent contains NaN or Infinity, which an answer cannot repeat
        detail = [{k: e[k] for k in ("type", "loc", "msg")} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": detail})


@app.exception_handler(scim._ScimError)
async def _scim_error_handler(_request: Request, exc: scim._ScimError):
    return scim.scim_error_response(exc)


app.include_router(alerts.router, prefix=_API_PREFIX)
app.include_router(push_router.router, prefix=_API_PREFIX)
app.include_router(app_release.router, prefix=_API_PREFIX)
app.include_router(rules.router, prefix=_API_PREFIX)
app.include_router(ingest.router, prefix=_API_PREFIX)
app.include_router(search.router, prefix=_API_PREFIX)
app.include_router(stats.router, prefix=_API_PREFIX)
app.include_router(threat_intel.router, prefix=_API_PREFIX)
app.include_router(saved_searches.router, prefix=_API_PREFIX)
app.include_router(watchlists.router, prefix=_API_PREFIX)
app.include_router(cases.router, prefix=_API_PREFIX)
app.include_router(compliance.router, prefix=_API_PREFIX)
app.include_router(ueba.router, prefix=_API_PREFIX)
app.include_router(connectors.router, prefix=_API_PREFIX)
app.include_router(retention.router, prefix=_API_PREFIX)
app.include_router(playbooks.router, prefix=_API_PREFIX)
app.include_router(assets.router, prefix=_API_PREFIX)
app.include_router(network_scanner.router, prefix=_API_PREFIX)
app.include_router(network.router, prefix=_API_PREFIX)
app.include_router(admin.router, prefix=_API_PREFIX)
app.include_router(integrations.router, prefix=_API_PREFIX)
app.include_router(threat_feeds.router, prefix=_API_PREFIX)
from app.routers import tenants as _tenants  # noqa: E402
app.include_router(_tenants.router, prefix=_API_PREFIX)
app.include_router(detections.router, prefix=_API_PREFIX)
app.include_router(detections.attack_router, prefix=_API_PREFIX)
app.include_router(agent.router, prefix=_API_PREFIX)
app.include_router(demo.router, prefix=_API_PREFIX)
app.include_router(ai_router.router, prefix=_API_PREFIX)

# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/health", tags=["health"], summary="Health check")
async def health_check() -> JSONResponse:
    """Returns service liveness status and basic component states."""
    return JSONResponse(
        content={
            "status": "ok",
            "version": settings.APP_VERSION,
            "syslog": {"running": syslog_server.is_running},
        }
    )

@app.get("/health/ready", tags=["health"], summary="Readiness: database and Redis reachable")
async def readiness_check() -> JSONResponse:
    """For load balancers and Kubernetes readinessProbe. 503 while a dependency is down."""
    import asyncio as _asyncio

    from sqlalchemy import text as _text

    checks: dict = {}
    try:
        from app.database import AsyncSessionLocal
        async with AsyncSessionLocal() as _db:
            await _asyncio.wait_for(_db.execute(_text("SELECT 1")), timeout=3)
        checks["database"] = "ok"
    except Exception as exc:
        checks["database"] = f"error: {type(exc).__name__}"
    try:
        import redis.asyncio as _aioredis
        r = _aioredis.from_url(settings.REDIS_URL, socket_connect_timeout=3)
        try:
            await _asyncio.wait_for(r.ping(), timeout=3)
        finally:
            await r.aclose()
        checks["redis"] = "ok"
    except Exception as exc:
        checks["redis"] = f"error: {type(exc).__name__}"
    ok = all(v == "ok" for v in checks.values())
    return JSONResponse(status_code=200 if ok else 503,
                        content={"status": "ready" if ok else "not_ready", "checks": checks})


@app.get("/metrics", tags=["health"], include_in_schema=False)
async def prometheus_metrics(request: Request) -> Response:
    """Prometheus exposition. Requires ``Authorization: Bearer $METRICS_TOKEN`` when it is set."""
    import hmac as _hmac

    if settings.METRICS_TOKEN:
        supplied = request.headers.get("authorization", "")
        if not _hmac.compare_digest(supplied, f"Bearer {settings.METRICS_TOKEN}"):
            return Response(status_code=401)
    from app.services import metrics
    body, content_type = metrics.render()
    return Response(content=body, media_type=content_type)


# ---------------------------------------------------------------------------
# React SPA static files and catch-all fallback
# ---------------------------------------------------------------------------

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "..", "static")

if os.path.isdir(_STATIC_DIR):
    # Mount assets (JS, CSS, images) at /static so they are served directly.
    _ASSETS_DIR = os.path.join(_STATIC_DIR, "assets")
    if os.path.isdir(_ASSETS_DIR):
        app.mount("/assets", StaticFiles(directory=_ASSETS_DIR), name="assets")

    app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

    _INDEX_HTML = os.path.join(_STATIC_DIR, "index.html")

    @app.api_route("/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    async def spa_fallback(request: Request, full_path: str) -> FileResponse:
        """Serve index.html for all unmatched routes so the React router works."""
        return FileResponse(_INDEX_HTML)
else:
    logger.warning(
        "Static directory '%s' not found. React frontend will not be served. "
        "Build the frontend and place the output in backend/static/.",
        _STATIC_DIR,
    )
