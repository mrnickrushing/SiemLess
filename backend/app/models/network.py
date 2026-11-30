"""What network probes (endpoint agents with networks in their config) find and watch."""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.tenant_mixin import TenantMixin


def _endpoint_fk(**kw):
    return mapped_column(String(36), ForeignKey("endpoints.id", ondelete="CASCADE"), **kw)


class NetworkProbe(TenantMixin, Base):
    __tablename__ = "network_probes"

    endpoint_id: Mapped[str] = _endpoint_fk(primary_key=True)
    networks: Mapped[list] = mapped_column(JSON, nullable=False)          # what the agent's own config allows
    baselined: Mapped[list] = mapped_column(JSON, nullable=False)         # networks scanned once: new devices stand out
    scan_queued: Mapped[dict] = mapped_column(JSON, nullable=False)       # network -> when its last scan was queued
    scan_interval_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=6, server_default="6")  # 0: off
    alert_new: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    reported_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    offline_since: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    internet_up: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    internet_latency_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    outages: Mapped[list] = mapped_column(JSON, nullable=False)           # the last internet outages, newest first


class NetworkDevice(TenantMixin, Base):
    __tablename__ = "network_devices"
    __table_args__ = (UniqueConstraint("endpoint_id", "ident", name="uq_network_devices_ident"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    endpoint_id: Mapped[str] = _endpoint_fk(nullable=False)
    ident: Mapped[str] = mapped_column(String(64), nullable=False)        # mac:… or, when it has none, ip:…
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    mac_address: Mapped[Optional[str]] = mapped_column(String(17), nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)  # given by a person
    open_ports: Mapped[list] = mapped_column(JSON, nullable=False)
    online: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    latency_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    known: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    watched: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    watch_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")  # checks in a row
    down_since: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class NetworkSample(TenantMixin, Base):
    """Five minutes of checks of one device, or of a probe's internet connection (subject_id is the endpoint's)."""

    __tablename__ = "network_samples"

    subject_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    endpoint_id: Mapped[str] = _endpoint_fk(nullable=False)
    ok: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0)
