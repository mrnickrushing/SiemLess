"""
Pipe queries against ClickHouse.

Uses a real ClickHouse server when SIEMLESS_TEST_CLICKHOUSE_URL is set (CI
runs one as a service container), otherwise embedded ClickHouse (chdb) when
it is installed. Every query must give the same result:
* pushed down to ClickHouse and evaluated in Python over ClickHouse rows;
* on ClickHouse and on PostgreSQL (when SIEMLESS_TEST_DATABASE_URL is set).
"""
import importlib.util
import os
import uuid

import httpx
import pytest
import pytest_asyncio

from app.services import clickhouse as ch
from app.services.query.clickhouse import Compiler, Unsupported
from tests.test_query.test_query_postgres import QUERIES, make_events

CH_URL = os.environ.get("SIEMLESS_TEST_CLICKHOUSE_URL")
HAVE_CH = bool(CH_URL) or importlib.util.find_spec("chdb") is not None
DB_URL = os.environ.get("SIEMLESS_TEST_DATABASE_URL")
ch_only = pytest.mark.skipif(not HAVE_CH, reason="no ClickHouse (SIEMLESS_TEST_CLICKHOUSE_URL or chdb)")


def test_params_use_escaped_format():
    assert ch.escape_param("a\\b\tc\nd") == "a\\\\b\\tc\\nd"


def test_compiler_binds_values_and_reads_json_as_text():
    from sqlalchemy import func, or_

    from app.models.event import SecurityEvent as E

    c = Compiler()
    out = c.expr(or_(E.user == "x'; DROP TABLE t; --", E.parsed_fields[("a", "b")].as_string().ilike("%y%")))
    assert "DROP" not in out and "{p0:String}" in out and "JSONType(parsed_fields, {p1:String}, {p2:String})" in out
    assert c.params["p0"] == "x'; DROP TABLE t; --"
    with pytest.raises(Unsupported):
        Compiler().expr(func.upper(E.user) == "X")


async def test_http_client_sends_parameters_and_credentials():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text='{"n":1}\n')

    client = ch.HTTPClient("http://ch:8123", "reader", "s3cret", transport=httpx.MockTransport(handler))
    rows = await client.query("SELECT {p0:String} AS n", {"p0": "a\\\\b"})
    await client.insert("db.t", [{"a": 1}])
    await client.close()
    assert rows == [{"n": 1}]
    assert seen[0].url.params["param_p0"] == "a\\\\b" and seen[0].content.endswith(b"FORMAT JSONEachRow")
    assert seen[0].headers["x-clickhouse-user"] == "reader" and seen[0].headers["x-clickhouse-key"] == "s3cret"
    assert seen[1].url.params["query"] == "INSERT INTO db.t FORMAT JSONEachRow"


def test_sink_drops_oldest_when_full():
    s = ch.Sink(max_rows=2)
    s.enqueue([{"id": uuid.uuid4(), "log_type": str(i)} for i in range(3)])
    assert [r["log_type"] for r in s.buffer] == ["1", "2"] and s.dropped == 1


@pytest_asyncio.fixture(scope="module")
async def ch_events():
    from app.config import settings

    old_db = settings.CLICKHOUSE_DATABASE
    settings.CLICKHOUSE_DATABASE = "siemless_test"
    client = ch.HTTPClient(CH_URL) if CH_URL else ch.EmbeddedClient()
    ch.set_client(client)
    await ch.ensure_schema(client)
    tag = f"pytest-{uuid.uuid4().hex[:8]}"
    sink = ch.Sink()
    sink.enqueue(make_events(tag))
    assert await sink.flush(client) == 18
    yield tag
    await client.command(f"ALTER TABLE siemless_test.{ch.TABLE} DELETE WHERE log_source = '{tag}'")
    ch.set_client(None)
    settings.CLICKHOUSE_DATABASE = old_db


def _normalise(res):
    return res["columns"], res["rows"]


@ch_only
@pytest.mark.parametrize("pipeline", QUERIES)
async def test_clickhouse_pushdown_matches_python(ch_events, pipeline):
    from app.services.query.runner import execute

    q = f"log_source:{ch_events} {pipeline}"
    pushed = await execute(None, q, backend="clickhouse")
    python = await execute(None, q, backend="clickhouse", pushdown=False)
    assert pushed["stats"]["backend"] == "clickhouse"
    assert _normalise(pushed) == _normalise(python), (pushed["rows"], python["rows"])


@ch_only
@pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")
@pytest.mark.parametrize("pipeline", QUERIES)
async def test_clickhouse_matches_postgres(ch_events, pipeline):
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.models.event import SecurityEvent
    from app.services.query.runner import execute

    engine = create_async_engine(DB_URL)
    async with AsyncSession(engine) as session:
        session.add_all(make_events(ch_events))
        await session.commit()
        try:
            q = f"log_source:{ch_events} {pipeline}"
            pg = await execute(session, q, backend="postgres")
            await session.rollback()
            chr_ = await execute(None, q, backend="clickhouse")
            assert _normalise(chr_) == _normalise(pg), (chr_["rows"], pg["rows"])
        finally:
            await session.execute(delete(SecurityEvent).where(SecurityEvent.log_source == ch_events))
            await session.commit()
    await engine.dispose()


@ch_only
async def test_unconfigured_or_bad_backend_is_a_query_error(ch_events):
    from app.services.query import QueryError
    from app.services.query.runner import execute

    with pytest.raises(QueryError, match="unknown query backend"):
        await execute(None, "* | stats count()", backend="mongo")
    with pytest.raises(QueryError, match="Unknown search field"):
        await execute(None, "nosuchfield:x | stats count()", backend="clickhouse")


@ch_only
@pytest.mark.skipif(not DB_URL, reason="SIEMLESS_TEST_DATABASE_URL not set")
async def test_backfill_copies_once(ch_events, monkeypatch):
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.cli.clickhouse import _backfill
    from app.models.event import SecurityEvent

    engine = create_async_engine(DB_URL)
    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    tag = f"pytest-bf-{uuid.uuid4().hex[:8]}"
    async with Session() as db:
        db.add_all(make_events(tag))
        await db.commit()
    count_sql = f"SELECT count() AS n FROM siemless_test.{ch.TABLE} WHERE log_source = {{t:String}} " \
                "SETTINGS output_format_json_quote_64bit_integers=0"
    try:
        await _backfill(days=400, batch=7)
        await _backfill(days=400, batch=7)
        assert (await ch.get_client().query(count_sql, {"t": tag}))[0]["n"] == 18
    finally:
        async with Session() as db:
            await db.execute(delete(SecurityEvent).where(SecurityEvent.log_source == tag))
            await db.commit()
        await engine.dispose()


def test_http_client_works_across_event_loops():
    """A keep-alive connection belongs to the loop that opened it; the client must not reuse it elsewhere."""
    import asyncio
    import http.server
    import threading

    class KeepAlive(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))
            body = b'{"n":1}\n'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), KeepAlive)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        client = ch.HTTPClient(f"http://127.0.0.1:{srv.server_address[1]}")
        for _ in range(3):
            assert asyncio.run(client.query("SELECT 1")) == [{"n": 1}]
    finally:
        srv.shutdown()
