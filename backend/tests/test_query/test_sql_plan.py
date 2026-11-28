"""SQL pushdown planning and compilation (no database needed)."""
from sqlalchemy.dialects import postgresql

from app.models.event import SecurityEvent
from app.services.query import sql
from app.services.query.parser import parse_query


def plan_for(q):
    return sql.plan(parse_query(q).stages)


def compiled(stmt):
    return stmt.compile(dialect=postgresql.dialect())


def test_stats_sort_head_pushed_down():
    p = plan_for("x | stats count() as n, dc(user) as u by source_ip | sort -n | head 5 | where u > 1")
    assert p.kind == "agg" and p.pushed == [0, 1, 2] and p.rest_start == 3 and p.limit == 5


def test_leading_where_pushed_down():
    p = plan_for("x | where parsed_fields.eventName = 'StopLogging' and user != 'ci' | stats count() by user")
    assert p.kind == "agg" and p.pushed == [0, 1] and len(p.where) == 1


def test_eval_blocks_pushdown():
    p = plan_for("x | eval api = parsed_fields.eventName | stats count() by api")
    assert p.kind == "events" and p.pushed == [] and p.rest_start == 0


def test_inexact_where_stays_in_python():
    # numeric-looking string equality and string ordering keep Python semantics
    assert plan_for("x | where parsed_fields.code = '007'").pushed == []
    assert plan_for("x | where user > 'm'").pushed == []
    assert plan_for("x | where lower(user) = 'bob'").pushed == []


def test_min_max_over_json_stays_in_python():
    assert plan_for("x | stats max(parsed_fields.bytes) by user").kind == "events"
    assert plan_for("x | stats max(destination_port) by user").kind == "agg"


def test_events_sort_head():
    p = plan_for("x | sort -risk_score | head 20 | table user")
    assert p.kind == "events" and p.limit == 20 and p.order == [("risk_score", True)]


def test_user_values_are_bound_never_inlined():
    evil = "x'); DROP TABLE security_events; --"
    p = plan_for(f"x | where user = \"{evil}\" or parsed_fields.a.b contains \"{evil}\" | stats count() by user")
    q, _, _ = sql.build_agg_query(p, [], 100)
    text = str(compiled(q))
    assert "DROP TABLE" not in text
    params = compiled(q).params
    assert any(isinstance(v, str) and "drop table" in v.lower() for v in params.values())


def test_json_path_is_bound_as_array():
    p = plan_for("x | stats count() by parsed_fields.userIdentity.type")
    q, _, _ = sql.build_agg_query(p, [], 100)
    c = compiled(q)
    assert "#>>" in str(c)
    assert ("userIdentity", "type") in [tuple(v) for v in c.params.values() if isinstance(v, (list, tuple))]


def test_timechart_uses_date_bin():
    p = plan_for("x | timechart span=15m count() by action")
    q, by, _ = sql.build_agg_query(p, [SecurityEvent.log_type == "okta"], 100)
    assert "date_bin" in str(compiled(q)) and by == ["action"]
