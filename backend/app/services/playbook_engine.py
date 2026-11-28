"""
Backwards-compatible entry point for the SOAR engine.

The engine now lives in :mod:`app.services.soar` (safe expressions, a
resumable executor with approval gates and dry-run, and the response action
library). Existing callers keep importing ``playbook_engine`` from here.
"""
from app.services.soar.engine import PlaybookEngine, engine as playbook_engine  # noqa: F401

__all__ = ["PlaybookEngine", "playbook_engine"]
