import logging
import sys
from typing import Optional

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEFAULT_SECRET_KEYS = {
    "changeme-super-secret-key-for-production",
    "change-me-in-production-use-openssl-rand-hex-32",
    "changeme",
    "secret",
}

_DEFAULT_PASSWORDS = {
    "admin",
    "password",
    "changeme",
    "siemless",
}

_log = logging.getLogger(__name__)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "SiemLess"
    APP_VERSION: str = "1.1.0"
    DEBUG: bool = False

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://siemless:siemless@localhost:5432/siemless"

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"

    # Security
    SECRET_KEY: str = "changeme-super-secret-key-for-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Admin credentials
    ADMIN_USERNAME: str = "admin"
    ADMIN_PASSWORD: Optional[str] = None

    # Role for authenticated users not listed in org_users (e.g. SSO users who
    # were never provisioned): admin | analyst | readonly. Fails closed.
    RBAC_DEFAULT_ROLE: str = "readonly"

    # CORS
    CORS_ORIGINS: str = "*"

    # Port
    PORT: int = 8000

    # Syslog server
    SYSLOG_HOST: str = "0.0.0.0"
    SYSLOG_PORT: int = 5514
    SYSLOG_ENABLED: bool = True

    # Threat intel
    THREAT_INTEL_VIRUSTOTAL_KEY: Optional[str] = None
    THREAT_INTEL_ABUSEIPDB_KEY: Optional[str] = None
    # MSSP multi-tenancy: organizations are tenants; PostgreSQL row-level security isolates them.
    # Let admins scan private networks from the server itself. Off: scans run through agents on those networks.
    NETWORK_SCAN_FROM_SERVER: bool = False
    # Pass approved remote actions and sessions on to agents whose own config allows them. Never in DEMO_MODE.
    REMOTE_CONTROL: bool = False
    MULTI_TENANT: bool = False
    PROVIDER_TENANT: str = "default"              # the organization whose staff see every tenant
    # ClickHouse event store (optional): events are also written there for long retention and fast queries.
    CLICKHOUSE_URL: Optional[str] = None          # e.g. http://clickhouse:8123
    CLICKHOUSE_USER: str = "default"
    CLICKHOUSE_PASSWORD: Optional[str] = None
    CLICKHOUSE_DATABASE: str = "siemless"
    CLICKHOUSE_TTL_DAYS: int = 365
    QUERY_BACKEND: str = "postgres"               # postgres | clickhouse: default backend for pipe queries
    # Retro-hunt indicators a feed pull adds over this many days of stored events (0 = off).
    RETROHUNT_DAYS: int = 30
    RETROHUNT_MAX_INDICATORS: int = 5000

    # SMTP
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: int = 587
    SMTP_USER: Optional[str] = None
    SMTP_PASS: Optional[str] = None
    SMTP_TLS: bool = True
    ALERT_EMAIL: Optional[str] = None

    # Slack / webhook
    SLACK_WEBHOOK_URL: Optional[str] = None
    ALERT_WEBHOOK_URL: Optional[str] = None

    # Push notifications to the iOS app (docs/ios-push.md). Off until EXPO_PUSH is on (sent through Expo's push
    # service, no key needed) or all three APNS_* are set (sent straight to Apple). EXPO_PUSH wins.
    EXPO_PUSH: bool = False
    EXPO_ACCESS_TOKEN: Optional[str] = None       # only if the Expo project enforces push security
    APNS_TEAM_ID: Optional[str] = None
    APNS_KEY_ID: Optional[str] = None
    APNS_PRIVATE_KEY: Optional[str] = None        # contents of AuthKey_XXXX.p8 (PEM, \n-escaped or base64)
    APNS_TOPIC: str = "com.rushingtechnologies.siemless"

    # GeoIP
    GEOIP_DB_PATH: Optional[str] = "/data/GeoLite2-City.mmdb"

    # Pagination
    # Default lowered from 500 -> 100. Hard-clamped to 200 by validator
    # below to prevent accidental DB overload from large page requests.
    DEFAULT_PAGE_SIZE: int = 50
    MAX_PAGE_SIZE: int = 100

    # Correlation engine
    CORRELATION_ENABLED: bool = True
    CORRELATION_WINDOW_CLEANUP_INTERVAL: int = 60
    # Where sliding-window state lives: "memory" (one API process only) or
    # "redis" (required for uvicorn --workers > 1 or several replicas).
    CORRELATION_STATE_BACKEND: str = "memory"
    CORRELATION_REDIS_URL: Optional[str] = None  # defaults to REDIS_URL

    # Detection-as-code library (backend/detections). On startup new built-in
    # rules are inserted; set DETECTIONS_SYNC_OVERWRITE=true to also reset
    # existing built-in rules to the library version (enabled flag is kept).
    DETECTIONS_SYNC_ON_STARTUP: bool = True
    DETECTIONS_SYNC_OVERWRITE: bool = False

    # Response playbook library (backend/playbooks). New library playbooks are
    # inserted in dry_run mode; an admin switches each one live in the UI.
    PLAYBOOKS_SYNC_ON_STARTUP: bool = True
    PLAYBOOKS_SYNC_OVERWRITE: bool = False

    # AI agent guardrails: proposed containment actions expire if no human
    # approves them within this many minutes. Approved actions are POSTed to
    # CONTAINMENT_WEBHOOK_URL (your SOAR / firewall automation) when set.
    AGENT_ACTION_TTL_MINUTES: int = 240
    CONTAINMENT_WEBHOOK_URL: Optional[str] = None

    # Public demo (see docs/demo.md). DEMO_MODE seeds scripted attack
    # scenarios, replays one every DEMO_REPLAY_INTERVAL_MINUTES, prunes data
    # older than DEMO_RETENTION_HOURS, and enables POST /auth/demo-login, which
    # issues a read-only session. Never enable it on a SIEM holding real data:
    # pruning deletes events, alerts and cases.
    DEMO_MODE: bool = False
    DEMO_USERNAME: str = "demo"
    DEMO_SESSION_MINUTES: int = 120
    DEMO_REPLAY_INTERVAL_MINUTES: int = 10
    DEMO_RETENTION_HOURS: int = 24
    DEMO_REPLAY_COOLDOWN_SECONDS: int = 120
    DEMO_STEP_PAUSE_SECONDS: float = 2.5
    DEMO_SCENARIOS: str = "cloud-account-takeover,kubernetes-breakout"

    # AI copilot and live AI triage (see docs/ai-copilot.md). Without a key the
    # copilot runs in offline mode (docs search + guided walkthroughs) and AI
    # triage is unavailable. ANTHROPIC_KEY is accepted as an alias.
    ANTHROPIC_API_KEY: Optional[str] = Field(
        default=None, validation_alias=AliasChoices("ANTHROPIC_API_KEY", "ANTHROPIC_KEY"))
    AI_ENABLED: bool = True
    AI_COPILOT_MODEL: str = "claude-sonnet-5-5"
    AI_TRIAGE_MODEL: str = "claude-opus-5-5"
    AI_COPILOT_EFFORT: str = "low"
    AI_TRIAGE_EFFORT: str = "high"
    AI_EVENT_EFFORT: str = "medium"  # AI triage of one event (uses AI_TRIAGE_MODEL)
    # Tokens (input + output, all models) per UTC day; 0 = unlimited.
    AI_DAILY_TOKEN_BUDGET: int = 2_000_000
    AI_USER_DAILY_TOKEN_BUDGET: int = 200_000
    # off | high | critical — auto-triage new alerts at or above this severity
    AI_AUTO_TRIAGE: str = "off"
    AI_TRIAGE_CONCURRENCY: int = 1
    AI_TRIAGE_MAX_TOOL_CALLS: int = 12
    AI_TRIAGE_MAX_TOKENS: int = 16000
    AI_TRIAGE_TIMEOUT_SECONDS: int = 240
    AI_TRIAGE_POLL_SECONDS: int = 20
    AI_COPILOT_MAX_TOOL_CALLS: int = 6

    # SLA tracking (minutes until breach; 0 = disabled for that severity)
    SLA_CRITICAL_MINUTES: int = 15
    SLA_HIGH_MINUTES: int = 60
    SLA_CHECK_INTERVAL: int = 300  # seconds between SLA checks

    # Retention (days; 0 = disabled)
    EVENT_RETENTION_DAYS: int = 90
    # Content packs (docs/content-packs.md). Comma-separated base64 Ed25519 public keys that may sign
    # uploaded packs; built-in packs are trusted. PACKS_AUTO_INSTALL: built-in pack ids to install at start.
    PACK_TRUSTED_KEYS: str = ""
    PACKS_ALLOW_UNSIGNED: bool = False
    PACKS_AUTO_INSTALL: str = ""
    # Bearer token for GET /metrics (Prometheus). Unset = /metrics is open (keep it on a private network).
    METRICS_TOKEN: Optional[str] = None
    # Search / pipe-query requests per user per minute (per worker)
    SEARCH_RATE_LIMIT_PER_MINUTE: int = 60
    # security_events is partitioned by day (migration 0023); keep this many
    # future days created ahead. Expired days are dropped whole.
    EVENT_PARTITION_PREMAKE_DAYS: int = 7
    RETENTION_CHECK_INTERVAL: int = 86400  # seconds between purge runs (1 day)

    # UEBA
    UEBA_ENABLED: bool = False
    UEBA_ANOMALY_THRESHOLD: float = 60.0

    # Asset discovery
    ASSET_DISCOVERY_ENABLED: bool = True

    # S3 / archival
    S3_BUCKET: Optional[str] = None
    S3_PREFIX: str = "siemless/cold/"
    AWS_REGION: str = "us-east-1"

    # Kafka
    KAFKA_BOOTSTRAP_SERVERS: Optional[str] = None
    KAFKA_TOPIC: str = "siemless-events"
    KAFKA_GROUP_ID: str = "siemless-consumer"

    # Public base URL — required for OIDC absolute redirect URIs.
    # Must include scheme and host, e.g. https://siem.example.com
    PUBLIC_BASE_URL: str = "http://localhost:8000"

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def normalise_db_url(cls, v: str) -> str:
        """Convert postgres:// or postgresql:// to postgresql+asyncpg://."""
        if v.startswith("postgres://"):
            v = "postgresql+asyncpg://" + v[len("postgres://"):]
        elif v.startswith("postgresql://"):
            v = "postgresql+asyncpg://" + v[len("postgresql://"):]
        return v

    @field_validator("MAX_PAGE_SIZE", mode="before")
    @classmethod
    def clamp_max_page_size(cls, v: int) -> int:
        """Hard ceiling of 200 regardless of env var to protect the DB."""
        _HARD_CEILING = 200
        v = int(v)
        if v > _HARD_CEILING:
            _log.warning(
                "MAX_PAGE_SIZE=%d exceeds hard ceiling %d — clamping.",
                v,
                _HARD_CEILING,
            )
            return _HARD_CEILING
        return v

    @model_validator(mode="after")
    def enforce_production_secrets(self) -> "Settings":
        errors = []
        if self.ADMIN_PASSWORD is None:
            errors.append(
                "ADMIN_PASSWORD is not set. "
                "Set it via the ADMIN_PASSWORD environment variable."
            )
        if self.DEBUG:
            if errors:
                _log.warning(
                    "SiemLess running in DEBUG mode with missing/weak configuration: %s",
                    "; ".join(errors),
                )
            return self
        if self.SECRET_KEY.lower() in _DEFAULT_SECRET_KEYS:
            errors.append(
                "SECRET_KEY is set to a known default. "
                "Generate one with: openssl rand -hex 32"
            )
        if self.ADMIN_PASSWORD is not None and self.ADMIN_PASSWORD.lower() in _DEFAULT_PASSWORDS:
            errors.append(
                "ADMIN_PASSWORD is set to a known default. "
                "Set a strong password via the ADMIN_PASSWORD environment variable."
            )
        if errors:
            msg = "\n".join(f"  - {e}" for e in errors)
            # Print directly to stderr before raising so the message is
            # visible in platform logs even when the exception is caught.
            print(
                f"\n[SiemLess] FATAL: Insecure configuration detected:\n{msg}\n"
                "Set DEBUG=true to bypass this check in development.\n",
                file=sys.stderr,
                flush=True,
            )
            raise RuntimeError(
                f"Insecure configuration: {'; '.join(errors)}"
            )
        return self

    @property
    def cors_origins_list(self) -> list[str]:
        if self.CORS_ORIGINS.strip() == "*":
            if not self.DEBUG:
                _log.warning(
                    "CORS_ORIGINS is set to '*' in production. "
                    "Set CORS_ORIGINS to your frontend origin(s) to restrict cross-origin access."
                )
            return ["*"]
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()
