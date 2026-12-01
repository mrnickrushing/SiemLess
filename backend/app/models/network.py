"""What network probes (endpoint agents with networks in their config) find and watch."""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, func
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
    cve_daily: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")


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


class NetworkHealth(TenantMixin, Base):
    """What one device says about itself over SNMP. Read by the agent; nothing here is taken on trust."""

    __tablename__ = "network_health"

    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("network_devices.id", ondelete="CASCADE"), primary_key=True)
    endpoint_id: Mapped[str] = _endpoint_fk(nullable=False)
    reported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)   # last report, good or not
    answered_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    sys_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    descr: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    object_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    services: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    model: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    firmware: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    serial: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    uptime_s: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    cpu: Mapped[Optional[float]] = mapped_column(Float, nullable=True)                # percent
    mem_used: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    mem_total: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    high_cpu: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")   # reports in a row
    high_mem: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    ports: Mapped[list] = mapped_column(JSON, nullable=False)
    watched_ports: Mapped[list] = mapped_column(JSON, nullable=False)                 # names, chosen by a person
    ports_down: Mapped[dict] = mapped_column(JSON, nullable=False)                    # name -> since when
    neighbours: Mapped[list] = mapped_column(JSON, nullable=False)                    # LLDP and CDP
    learned: Mapped[dict] = mapped_column(JSON, nullable=False)                       # port index -> hardware addresses
    mapped_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    product: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)        # CPE given by a person
    cve_product: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)    # CPE the list below is for
    cve_state: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)       # queued, checking, done, unknown, failed
    cve_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    cve_partial: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")


class NetworkMetric(TenantMixin, Base):
    """Five minutes of one device's load and traffic."""

    __tablename__ = "network_metrics"

    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("network_devices.id", ondelete="CASCADE"), primary_key=True)
    bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    cpu: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    mem: Mapped[Optional[float]] = mapped_column(Float, nullable=True)   # percent
    ports: Mapped[dict] = mapped_column(JSON, nullable=False)            # port index -> [in, out] bits per second


class NetworkCve(TenantMixin, Base):
    """A vulnerability the NVD lists for a device's product and version."""

    __tablename__ = "network_cves"

    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("network_devices.id", ondelete="CASCADE"), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    published: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    exploited: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)   # in CISA's list
    versioned: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)    # listed for versions, not for all
    conditional: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)  # only together with something else
    ignored: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")


class NetworkExporter(TenantMixin, Base):
    """A router or switch that sends traffic summaries to an agent."""

    __tablename__ = "network_exporters"

    endpoint_id: Mapped[str] = _endpoint_fk(primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(45), primary_key=True)
    format: Mapped[str] = mapped_column(String(20), nullable=False)
    sampled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    peers: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    bad: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")   # packets, in the last report
    reported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    reports: Mapped[list] = mapped_column(JSON, nullable=False)           # the last reports, so that a repeat does not count


class NetworkTraffic(TenantMixin, Base):
    """Five minutes of everything one exporter counted, in bytes."""

    __tablename__ = "network_traffic"

    endpoint_id: Mapped[str] = _endpoint_fk(primary_key=True)
    exporter: Mapped[str] = mapped_column(String(45), primary_key=True)
    bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    bytes_in: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bytes_out: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    internal: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    v6: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    other: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)


class NetworkFlow(TenantMixin, Base):
    """Five minutes of one device's traffic with one service (and, if the agent's config allows it, one peer)."""

    __tablename__ = "network_flows"

    endpoint_id: Mapped[str] = _endpoint_fk(primary_key=True)
    exporter: Mapped[str] = mapped_column(String(45), primary_key=True)
    bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    device_ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    peer_ip: Mapped[str] = mapped_column(String(45), primary_key=True)     # "": not told
    proto: Mapped[int] = mapped_column(Integer, primary_key=True)
    port: Mapped[int] = mapped_column(Integer, primary_key=True)          # proto and port 0: the rest
    bytes_in: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bytes_out: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)


class NetworkBackup(TenantMixin, Base):
    """How backing up one device's configuration goes. The backup itself stays with the agent."""

    __tablename__ = "network_backups"

    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("network_devices.id", ondelete="CASCADE"), primary_key=True)
    endpoint_id: Mapped[str] = _endpoint_fk(nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    reported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ok_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")  # in a row
    alerted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    command_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)                   # "back up now"


class NetworkConfig(TenantMixin, Base):
    """One version of a device's configuration, without its secrets: the agent removes them before sending it."""

    __tablename__ = "network_configs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    added: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)    # lines, against the version before
    removed: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class NetworkInspection(TenantMixin, Base):
    """What one device told the agent that asked it everything. All of it is the device's own word."""

    __tablename__ = "network_inspections"

    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("network_devices.id", ondelete="CASCADE"), primary_key=True)
    endpoint_id: Mapped[str] = _endpoint_fk(nullable=False)
    command_id: Mapped[str] = mapped_column(String(36), nullable=False)               # the last one asked for
    asked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    asked_by: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False)                   # waiting, done, failed
    error: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    done_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)  # when the facts are from
    every: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    ports: Mapped[list] = mapped_column(JSON, nullable=False)
    facts: Mapped[list] = mapped_column(JSON, nullable=False)
