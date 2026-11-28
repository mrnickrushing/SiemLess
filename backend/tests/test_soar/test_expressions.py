"""The playbook expression sandbox: what works, and everything that must not."""
import pytest

from app.services.soar.expressions import (
    ExpressionError, compile_expression, evaluate, render, template_expressions, truthy,
)

CTX = {
    "alert": {"severity": "high", "source_ips": ["203.0.113.9", "10.0.0.5"], "affected_users": ["mary"],
              "event": {"parsed_fields": {"responseElements": {"accessKey": {"accessKeyId": "AKIAEXAMPLE1234567"}}}},
              "hit_count": 3},
    "steps": {"ti": {"verdict": "malicious", "ok": True, "output": {"verdict": "malicious", "confidence": 90}}},
    "vars": {"allow": ["198.51.100.0/24"]},
    "item": "203.0.113.9",
}


@pytest.mark.parametrize("expr,expected", [
    ("alert.severity in ['high', 'critical']", True),
    ("steps.ti.verdict == 'malicious' and alert.hit_count >= 3", True),
    ("steps.ti.output.confidence > 80", True),
    ("alert.event.parsed_fields.responseElements.accessKey.accessKeyId", "AKIAEXAMPLE1234567"),
    ("alert.source_ips[0]", "203.0.113.9"),
    ("alert.source_ips[-1]", "10.0.0.5"),
    ("alert.source_ips[5]", None),
    ("alert.nope.deeper", None),
    ("public_ips(alert.source_ips)", ["203.0.113.9"]),
    ("is_private('10.0.0.5') and not is_private(item)", True),
    ("cidr_match('198.51.100.7', vars.allow)", True),
    ("len(alert.source_ips) + 1", 3),
    ("'user: ' + first(alert.affected_users)", "user: mary"),
    ("default(steps.missing.output, 'fallback')", "fallback"),
    ("'high' if alert.hit_count > 2 else 'low'", "high"),
    ("join(alert.source_ips, ';')", "203.0.113.9;10.0.0.5"),
    ("not null", True),
    ("alert['severity'] == 'high'", True),
    ("alert.source_ips[0:1]", ["203.0.113.9"]),
    ("'mal' in steps.ti.verdict", True),
    ("alert.severity < 3", False),               # incomparable types → False, not a crash
    ("null > 5", False),
])
def test_evaluates(expr, expected):
    assert evaluate(expr, CTX) == expected


@pytest.mark.parametrize("expr", [
    "__import__('os').system('id')",
    "().__class__.__bases__[0].__subclasses__()",
    "alert.__class__",
    "alert._secret",
    "open('/etc/passwd').read()",
    "eval('1+1')",
    "exec('x=1')",
    "getattr(alert, 'severity')",
    "[x for x in alert.source_ips]",
    "lambda: 1",
    "alert.severity.upper()",          # attribute calls
    "lower(x=alert.severity)",         # keyword args
    "2 ** 100000",                     # pow is not allowed
    "'a' * 10",                        # string repetition is not allowed
    "{'a': 1}",                        # dict displays are not allowed
    "x := 1",
    "alert.source_ips[::-1]",
    "a" * 1500,
    "",
])
def test_rejects_unsafe_or_invalid(expr):
    with pytest.raises(ExpressionError):
        evaluate(expr, CTX)


def test_deep_nesting_is_bounded():
    with pytest.raises(ExpressionError):
        compile_expression(" + ".join(["1"] * 400))


def test_runtime_type_errors_are_expression_errors():
    with pytest.raises(ExpressionError):
        evaluate("alert.source_ips - 1", CTX)
    with pytest.raises(ExpressionError):
        evaluate("int('not a number')", CTX)
    with pytest.raises(ExpressionError):
        evaluate("regex('x', '" + "a" * 300 + "')", CTX)


@pytest.mark.parametrize("pattern", ["(a+)+$", "(\\\\w*)*x", "([a-z]+)*@"])
def test_regex_refuses_catastrophic_backtracking(pattern):
    with pytest.raises(ExpressionError, match="nested quantifiers"):
        evaluate(f"regex('{'a' * 40}!', '{pattern}')", CTX)
    assert evaluate("regex('svc-backup01', '^svc-[a-z]+[0-9]{2}$')", CTX) is True


def test_truthy_defaults():
    assert truthy(None, CTX) is True
    assert truthy(False, CTX) is False
    assert truthy("steps.ti.ok", CTX) is True


def test_render_keeps_types_for_whole_expressions_and_interpolates_text():
    assert render("{{ alert.source_ips }}", CTX) == ["203.0.113.9", "10.0.0.5"]
    assert render("IP {{ alert.source_ips[0] }} by {{ first(alert.affected_users) }}", CTX) == "IP 203.0.113.9 by mary"
    assert render({"a": ["{{ alert.hit_count }}", "x"]}, CTX) == {"a": [3, "x"]}
    assert render("no templates", CTX) == "no templates"
    assert render("{{ alert.missing }}", CTX) is None
    assert render("{{ alert.source_ips }} and more", CTX) == "203.0.113.9, 10.0.0.5 and more"


def test_template_extraction():
    assert template_expressions({"a": "{{ x }}", "b": ["{{ y.z }} {{ w }}"]}) == [" x ", " y.z ", " w "]
