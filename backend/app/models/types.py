"""Column types that encrypt on write and decrypt on read (app.services.secrets_box).

Rows written before encryption was introduced are still readable: plaintext values pass
through decryption unchanged, and migration 0024 re-encrypts them in place.
"""
from sqlalchemy import JSON, Text
from sqlalchemy.types import TypeDecorator


class EncryptedJSON(TypeDecorator):
    """A JSON config whose credential-looking keys (secrets_box.SENSITIVE_KEYS) are encrypted."""

    impl = JSON
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        from app.services.secrets_box import encrypt_config
        return encrypt_config(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        from app.services.secrets_box import decrypt_config
        return decrypt_config(value)


class EncryptedText(TypeDecorator):
    """A whole text column encrypted (API keys, client secrets, MFA seeds)."""

    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value in (None, ""):
            return value
        from app.services.secrets_box import encrypt_str, is_encrypted
        return value if is_encrypted(value) else encrypt_str(value)

    def process_result_value(self, value, dialect):
        if value in (None, ""):
            return value
        from app.services.secrets_box import decrypt_str
        return decrypt_str(value)
