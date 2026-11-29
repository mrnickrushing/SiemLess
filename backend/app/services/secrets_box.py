"""
Encryption at rest for secrets SiemLess stores (integration credentials, MFA seeds).

Fernet (AES-128-CBC + HMAC-SHA256, authenticated) with a key derived from
``SECRET_KEY`` via HKDF-SHA256 and a purpose-specific salt, so the JWT signing
key and the storage key are different keys. Rotating ``SECRET_KEY`` therefore
requires re-encrypting stored secrets: keep it stable and back it up separately
from the database (docs/operations.md).

Encrypted values are stored as ``{"__enc__": "<fernet token>"}`` inside JSON
configs, or as the bare ``enc:v1:<token>`` string in text columns.
"""
from __future__ import annotations

import base64
from functools import lru_cache
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import settings

_PREFIX = "enc:v1:"
_MARK = "__enc__"

# Keys whose values are credentials, in any integration/connector config.
SENSITIVE_KEYS = {
    "api_token", "api_key", "token", "client_secret", "secret", "password", "secret_access_key",
    "aws_secret_access_key", "aws_access_key_id", "webhook_url", "routing_key", "private_key",
    "ca_cert_key", "access_token", "refresh_token", "integration_key", "service_account_json",
}


@lru_cache(maxsize=4)
def _fernet(secret_key: str) -> Fernet:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"siemless/secrets-at-rest/v1",
               info=b"fernet").derive(secret_key.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_str(value: str) -> str:
    return _PREFIX + _fernet(settings.SECRET_KEY).encrypt(value.encode()).decode()


def decrypt_str(value: str) -> str:
    if not isinstance(value, str) or not value.startswith(_PREFIX):
        return value
    try:
        return _fernet(settings.SECRET_KEY).decrypt(value[len(_PREFIX):].encode()).decode()
    except InvalidToken:
        raise ValueError("stored secret cannot be decrypted (was SECRET_KEY changed?)") from None


def is_encrypted(value: Any) -> bool:
    return (isinstance(value, dict) and set(value) == {_MARK}) or (isinstance(value, str) and value.startswith(_PREFIX))


def encrypt_config(config: dict | None) -> dict:
    """Encrypt every sensitive value in a (possibly nested) config. Idempotent."""
    def walk(obj):
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k in SENSITIVE_KEYS and isinstance(v, str) and v and not is_encrypted(v):
                    out[k] = {_MARK: encrypt_str(v)}
                else:
                    out[k] = walk(v) if not is_encrypted(v) else v
            return out
        if isinstance(obj, list):
            return [walk(v) for v in obj]
        return obj
    return walk(dict(config or {}))


def decrypt_config(config: dict | None) -> dict:
    def walk(obj):
        if isinstance(obj, dict):
            if set(obj) == {_MARK}:
                return decrypt_str(obj[_MARK])
            return {k: walk(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [walk(v) for v in obj]
        return obj
    return walk(dict(config or {}))
