"""Security headers and JSON logging."""
import json
import logging

from fastapi.testclient import TestClient

from app.logging_config import JsonFormatter
from app.main import app


def test_security_headers_on_api_responses():
    client = TestClient(app)
    r = client.get("/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    csp = r.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in csp and "script-src 'self'" in csp
    assert "unsafe-eval" not in csp


def test_json_log_lines_carry_level():
    record = logging.LogRecord("app.x", logging.WARNING, __file__, 1, "hello %s", ("world",), None)
    line = json.loads(JsonFormatter().format(record))
    assert line["level"] == "warning" and line["message"] == "hello world" and line["logger"] == "app.x"
