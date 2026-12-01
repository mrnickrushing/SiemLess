"""What endpoint agents report about their own machines, and the cloud apps they recognize."""
from datetime import date, datetime
from typing import Optional

from sqlalchemy import JSON, BigInteger, Boolean, Date, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.tenant_mixin import TenantMixin


def _endpoint_fk(**kw):
    return mapped_column(String(36), ForeignKey("endpoints.id", ondelete="CASCADE"), **kw)


class Computer(TenantMixin, Base):
    """The last report of one machine."""

    __tablename__ = "computers"

    endpoint_id: Mapped[str] = _endpoint_fk(primary_key=True)
    reported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    always_on: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    os_name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    uptime_s: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    cores: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    cpu: Mapped[Optional[float]] = mapped_column(Float, nullable=True)                # percent
    mem_used: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    mem_total: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    swap_used: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    swap_total: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    in_bps: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    out_bps: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    disks: Mapped[list] = mapped_column(JSON, nullable=False)                         # name, used, total
    services: Mapped[list] = mapped_column(JSON, nullable=False)                      # name, state
    processes: Mapped[list] = mapped_column(JSON, nullable=False)                     # name, cpu, mem
    wifi: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)                 # name, signal, rate
    gateway_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    internet_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    mbps: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    mbps_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    high_cpu: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")   # reports in a row
    high_mem: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    full: Mapped[list] = mapped_column(JSON, nullable=False)                          # names of full disks
    stopped: Mapped[dict] = mapped_column(JSON, nullable=False)                       # service -> reports in a row
    offline_since: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class ComputerMetric(TenantMixin, Base):
    """Five minutes of one machine."""

    __tablename__ = "computer_metrics"

    endpoint_id: Mapped[str] = _endpoint_fk(primary_key=True)
    bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    cpu: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    mem: Mapped[Optional[float]] = mapped_column(Float, nullable=True)                # percent
    signal: Mapped[Optional[float]] = mapped_column(Float, nullable=True)             # percent
    in_bps: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    out_bps: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    gateway_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    internet_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    mbps: Mapped[Optional[float]] = mapped_column(Float, nullable=True)


class CloudApp(TenantMixin, Base):
    """An app from the built-in list that was seen, and what people decided about it."""

    __tablename__ = "cloud_apps"

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    app_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    state: Mapped[str] = mapped_column(String(10), nullable=False, default="new", server_default="new")  # new, approved, blocked
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class CloudAppUse(TenantMixin, Base):
    """That a machine, or a device on its networks, looked an app up on one day. Not when, how often or what for."""

    __tablename__ = "cloud_app_uses"

    endpoint_id: Mapped[str] = _endpoint_fk(primary_key=True)
    device_ip: Mapped[str] = mapped_column(String(45), primary_key=True)              # empty: the machine itself
    app_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    day: Mapped[date] = mapped_column(Date, primary_key=True)
