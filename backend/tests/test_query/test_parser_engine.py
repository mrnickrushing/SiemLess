"""Pipe query language: parser and in-Python engine (no database needed)."""
from datetime import datetime, timedelta, timezone

import pytest

from app.services.query import engine
from app.services.query.parser import (
    Head, QueryError, Sort, Stats, Timechart, Top, Where, parse_expression, parse_query,
)

T0 = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


def rows():
    out = []
    for i in range(9):
        out.append({"timestamp": T0 + timedelta(minutes=i), "log_type": "okta", "action": "failed",
                    "source_ip": "192.0.2.99", "user": f"victim{i}@example.com",
                    "parsed_fields": {"outcome": {"result": "FAILURE"}, "eventType": "user.session.start"}})
    for i in range(3):
        out.append({"timestamp": T0 + timedelta(hours=2, minutes=i), "log_type": "okta", "action": "success",
                    "source_ip": "198.51.100.10", "user": "Jane.Doe@example.com",
                    "parsed_fields": {"outcome": {"result": "SUCCESS"}, "eventType": "user.session.start"}})
    out.append({"timestamp": T0 + timedelta(hours=3), "log_type": "ssh", "action": "failed",
                "source_ip": "203.0.113.42", "user": "root", "destination_port": 22,
                "parsed_fields": {"bytes": "1500"}})
    return out


def run(q, data=None):
    parsed = parse_query(q)
    res = engine.Result([dict(r) for r in (data or rows())], list(engine.DEFAULT_COLUMNS))
    for st in parsed.stages:
        res = engine.run_stage(st, res)
    return res


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class TestParser:
    def test_pipeline_shape(self):
        p = parse_query("log_type:okta action:failed | stats count() as fails, dc(user) as users "
                        "by source_ip | where users >= 5 | sort -fails | head 10")
        assert p.filter_text == "log_type:okta action:failed"
        assert [type(s) for s in p.stages] == [Stats, Where, Sort, Head]
        st = p.stages[0]
        assert [a.alias for a in st.aggs] == ["fails", "users"] and st.by == ["source_ip"]
        assert p.stages[2].keys == [("fails", True)] and p.stages[3].n == 10

    def test_timechart_and_inline_time(self):
        now = datetime(2026, 1, 15, 12, tzinfo=timezone.utc)
        p = parse_query("category:authentication earliest=-24h | timechart span=1h count() by action", now=now)
        assert p.filter_text == "category:authentication"
        assert p.earliest == now - timedelta(hours=24)
        tc = p.stages[0]
        assert isinstance(tc, Timechart) and tc.span_seconds == 3600 and tc.by == "action"

    def test_star_filter_and_top(self):
        p = parse_query("* | top 3 parsed_fields.eventName")
        assert p.filter_text == "" and isinstance(p.stages[0], Top) and p.stages[0].n == 3

    def test_pipe_inside_quotes_is_not_a_stage(self):
        p = parse_query('message:"a|b" | where message contains "x|y"')
        assert p.filter_text == 'message:"a|b"' and len(p.stages) == 1

    def test_kubernetes_style_field_names(self):
        e = parse_expression("parsed_fields.annotations.authorization.k8s.io/decision = 'allow'")
        assert e.left.path == "parsed_fields.annotations.authorization.k8s.io/decision"

    @pytest.mark.parametrize("q,needle,token", [
        ("x | stats foo(user)", "unknown aggregation", "foo"),
        ("x | bogus", "unknown command", "bogus"),
        ("x | where (a = 1", "expected ')'", ""),
        ("x | sort", "expected field name", ""),
        ("x | stats count() bogus", "unexpected", "bogus"),
        ("x | where lower(a, b) = 1", "takes 1-1 arguments", "lower"),
        ("x | timechart span=5x count()", "span", "5x"),
        ("x | head 99999999", "between", "99999999"),
        ("x | where a = 'oops", "unterminated", ""),
        ("x | where count(user) > 1", "aggregations belong in stats", "count"),
        ("x |  | head", "empty pipeline stage", ""),
        ("x earliest=yesterday", "cannot parse time", "yesterday"),
    ])
    def test_errors_point_at_the_token(self, q, needle, token):
        with pytest.raises(QueryError) as exc:
            parse_query(q)
        err = exc.value
        assert needle in err.message
        if token:
            assert q[err.position:err.position + len(token)] == token

    def test_limits(self):
        with pytest.raises(QueryError, match="too long"):
            parse_query("x" * 2001)
        with pytest.raises(QueryError, match="too many pipeline stages"):
            parse_query("x" + " | head 1" * 16)
        with pytest.raises(QueryError, match="nested too deeply"):
            parse_query("x | where " + "(" * 40 + "a" + ")" * 40)


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class TestEngine:
    def test_password_spray_hunt(self):
        res = run("x | stats count() as fails, dc(user) as users by source_ip | where users >= 5 | sort -fails")
        assert res.columns == ["source_ip", "fails", "users"]
        assert res.rows == [{"source_ip": "192.0.2.99", "fails": 9, "users": 9}]

    def test_eval_functions_and_json_paths(self):
        res = run("x | eval who=lower(user), ok=if(parsed_fields.outcome.result = 'SUCCESS', 1, 0), "
                  "tag=concat(log_type, ':', action) | stats sum(ok) as ok, values(tag) as tags by who "
                  "| where ok > 0")
        assert res.rows == [{"who": "jane.doe@example.com", "ok": 3, "tags": ["okta:success"]}]

    def test_case_insensitive_equality_and_numeric_strings(self):
        assert len(run("x | where user = 'jane.doe@EXAMPLE.com'").rows) == 3
        assert len(run("x | where parsed_fields.bytes > 1000").rows) == 1
        assert len(run("x | where parsed_fields.bytes > 'abc'").rows) == 0

    def test_in_like_contains_isnull(self):
        assert len(run("x | where user like 'victim%' and source_ip in ('192.0.2.99', '1.1.1.1')").rows) == 9
        assert len(run("x | where user not like 'victim%'").rows) == 4
        assert len(run("x | where message contains 'x' or isnull(destination_port)").rows) == 12
        assert len(run("x | where not isnull(destination_port)").rows) == 1

    def test_missing_field_semantics(self):
        assert len(run("x | where destination_port != 22").rows) == 12  # missing counts as !=
        assert len(run("x | where destination_port = null").rows) == 12

    def test_top_rare_dedup_rename_table(self):
        top = run("x | top 2 source_ip")
        assert top.rows[0] == {"source_ip": "192.0.2.99", "count": 9, "percent": 69.23}
        rare = run("x | rare 1 source_ip")
        assert rare.rows[0]["source_ip"] == "203.0.113.42"
        res = run("x | dedup source_ip | rename source_ip as ip | table ip")
        assert res.columns == ["ip"] and len(res.rows) == 3

    def test_sort_head_tail(self):
        res = run("x | sort -timestamp | head 1 | table user")
        assert res.rows[0]["user"] == "root"
        assert run("x | sort timestamp | tail 2").rows[-1]["user"] == "root"

    def test_earliest_latest_min_max(self):
        res = run("x | stats earliest(user) as first, latest(user) as last, min(timestamp) as t0, "
                  "max(destination_port) as port")
        row = res.rows[0]
        assert row["first"] == "victim0@example.com" and row["last"] == "root"
        assert row["t0"] == T0 and row["port"] == 22

    def test_timechart_fills_buckets(self):
        res = run("x | timechart span=1h count() by action")
        assert res.columns == ["_time", "failed", "success"]
        assert [r["_time"].hour for r in res.rows] == [12, 13, 14, 15]
        assert [r["failed"] for r in res.rows] == [9, 0, 0, 1]
        assert res.chart["type"] == "timechart"

    def test_stats_drops_rows_missing_by_field(self):
        res = run("x | stats count() by destination_port")
        assert res.rows == [{"destination_port": 22, "count": 1}]

    def test_arithmetic(self):
        res = run("x | where log_type = 'ssh' | eval kb = parsed_fields.bytes / 1000, d = 10 - 4 * 2, "
                  "z = 1 / 0 | table kb, d, z")
        assert res.rows == [{"kb": 1.5, "d": 2, "z": None, **{k: v for k, v in res.rows[0].items()
                                                             if k not in ("kb", "d", "z")}}]
