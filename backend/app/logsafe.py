"""Make untrusted values safe to put in a log line."""
from typing import Any


def log_safe(value: Any, limit: int = 200) -> str:
    """Neutralise CR/LF and other control characters so user data can't forge log lines."""
    text = str(value)[:limit].replace("\r", "\\r").replace("\n", "\\n")
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)
