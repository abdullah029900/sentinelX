"""SentinelX ORM models.

Tables: users, security_events, alerts, incidents (+ notes, evidence),
monitored_assets, file_integrity_records, threat_indicators (+ investigations),
automation_tasks (+ runs), reports, audit_logs, app_settings.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, Index,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base, utcnow

# ---------------------------------------------------------------- constants

SEVERITIES = ("critical", "high", "medium", "low", "info")
EVENT_SEVERITIES = SEVERITIES

INCIDENT_STATUSES = ("new", "investigating", "contained", "resolved", "closed")

ROLES = ("administrator", "soc_analyst", "security_engineer", "viewer")

CHANGE_TYPES = ("baseline", "modified", "created", "deleted", "restored")

AUTOMATION_STATUSES = ("idle", "queued", "running", "success", "failed", "error")

REPORT_TYPES = (
    "soc_activity", "incidents", "file_integrity", "threat_intelligence",
    "network_assessment", "automation", "custom",
)
REPORT_FORMATS = ("pdf", "csv", "json")


# ---------------------------------------------------------------- users

class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="viewer", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="user")


# ---------------------------------------------------------------- events & alerts

class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    source: Mapped[str] = mapped_column(String(120), index=True)           # host / sensor name
    source_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    event_type: Mapped[str] = mapped_column(String(80), index=True)        # auth_failed, sudo, ...
    category: Mapped[str] = mapped_column(String(60), default="other")    # authentication/process/system/...
    severity: Mapped[str] = mapped_column(String(20), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    raw_log: Mapped[str | None] = mapped_column(Text, nullable=True)       # original line
    investigation: Mapped[str] = mapped_column(String(30), default="unassigned")  # unassigned|reviewing|cleared
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)

    alert: Mapped["Alert | None"] = relationship(back_populates="event", uselist=False)


Index("ix_events_type_severity", SecurityEvent.event_type, SecurityEvent.severity)
Index("ix_events_ts_type", SecurityEvent.timestamp, SecurityEvent.event_type)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    event_id: Mapped[int | None] = mapped_column(ForeignKey("security_events.id"), nullable=True)
    rule_id: Mapped[str] = mapped_column(String(80))                       # detection rule that fired
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)  # open|acknowledged|resolved
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)

    event: Mapped["SecurityEvent | None"] = relationship(back_populates="alert")


# ---------------------------------------------------------------- incidents

class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_ref: Mapped[str] = mapped_column(String(20), unique=True, index=True)  # INC-0001
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(20), default="new", index=True)
    source: Mapped[str] = mapped_column(String(120), default="manual")     # detection|manual|automation|intel
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    assigned_to: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    assignee: Mapped["User | None"] = relationship()
    notes: Mapped[list["IncidentNote"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    evidence: Mapped[list["IncidentEvidence"]] = relationship(back_populates="incident", cascade="all, delete-orphan")


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    author_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    author_name: Mapped[str] = mapped_column(String(120), default="system")
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    incident: Mapped["Incident"] = relationship(back_populates="notes")


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40), default="log")           # log|alert|scan|intel|file
    ref: Mapped[str] = mapped_column(String(64), default="")               # referenced record id
    description: Mapped[str] = mapped_column(Text, default="")
    payload: Mapped[str | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    incident: Mapped["Incident"] = relationship(back_populates="evidence")


# ---------------------------------------------------------------- assets

class MonitoredAsset(Base):
    __tablename__ = "monitored_assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    hostname: Mapped[str] = mapped_column(String(120), index=True)
    ip_address: Mapped[str] = mapped_column(String(64), index=True)
    operating_system: Mapped[str] = mapped_column(String(120), default="Unknown")
    asset_type: Mapped[str] = mapped_column(String(40), default="host")   # host|server|network|endpoint
    status: Mapped[str] = mapped_column(String(20), default="online", index=True)  # online|offline|warning|critical
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


# ---------------------------------------------------------------- file integrity

class FileIntegrityRecord(Base):
    __tablename__ = "file_integrity_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    file_path: Mapped[str] = mapped_column(String(512), index=True)
    sha256_hash: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    change_type: Mapped[str] = mapped_column(String(20), index=True)        # baseline|modified|created|deleted|restored
    directory: Mapped[str] = mapped_column(String(512), default="")
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)

    # recorded events for the SOC: FIM changes become security events
    event_id: Mapped[int | None] = mapped_column(ForeignKey("security_events.id"), nullable=True)


Index("ix_fim_path_ts", FileIntegrityRecord.file_path, FileIntegrityRecord.timestamp)


# ---------------------------------------------------------------- threat intelligence

class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    indicator: Mapped[str] = mapped_column(String(512), index=True)
    indicator_type: Mapped[str] = mapped_column(String(20), index=True)     # ipv4|domain|url|hash
    reputation: Mapped[str] = mapped_column(String(40), default="unknown") # malicious|suspicious|clean|unknown
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)          # 0-100
    source: Mapped[str] = mapped_column(String(60), default="local")       # local-analysis|virustotal|abuseipdb|analyst
    context: Mapped[str | None] = mapped_column(JSON, nullable=True)        # API payload / analysis details
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class IntelInvestigation(Base):
    __tablename__ = "intel_investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("threat_indicators.id"), index=True)
    analyst_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    analyst_name: Mapped[str] = mapped_column(String(120), default="unknown")
    verdict: Mapped[str] = mapped_column(String(30), default="unknown")    # malicious|suspicious|clean|unknown
    confidence: Mapped[str] = mapped_column(String(20), default="low")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


# ---------------------------------------------------------------- automation

class AutomationTask(Base):
    __tablename__ = "automation_tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(60), unique=True, index=True)   # failed_login_analyzer
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(60), default="analysis")
    config: Mapped[dict] = mapped_column(JSON, default=dict)               # input configuration
    min_role: Mapped[str] = mapped_column(String(32), default="soc_analyst")
    last_status: Mapped[str] = mapped_column(String(20), default="idle", index=True)
    last_run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class AutomationRun(Base):
    __tablename__ = "automation_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    task_id: Mapped[int] = mapped_column(ForeignKey("automation_tasks.id"), index=True)
    status: Mapped[str] = mapped_column(String(20), index=True)            # success|failed|error
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    execution_time: Mapped[float] = mapped_column(Float, default=0.0)      # seconds
    trigger: Mapped[str] = mapped_column(String(20), default="manual")     # manual|scheduled|event
    triggered_by: Mapped[str] = mapped_column(String(120), default="unknown")
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)       # structured output
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


# ---------------------------------------------------------------- reporting

class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    report_type: Mapped[str] = mapped_column(String(40), index=True)
    title: Mapped[str] = mapped_column(String(255))
    format: Mapped[str] = mapped_column(String(10))                        # pdf|csv|json
    params: Mapped[dict | None] = mapped_column(JSON, nullable=True)      # filters used
    content: Mapped[str | None] = mapped_column(Text, nullable=True)       # inline (csv/json) content
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)  # pdf path
    generated_by: Mapped[str] = mapped_column(String(120), default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


# ---------------------------------------------------------------- audit & settings

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    user_email: Mapped[str] = mapped_column(String(255), default="anonymous")
    action: Mapped[str] = mapped_column(String(60), index=True)            # login, scan_run, incident_update...
    resource: Mapped[str] = mapped_column(String(120), default="")
    severity: Mapped[str] = mapped_column(String(20), default="info")
    details: Mapped[str | None] = mapped_column(JSON, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)

    user: Mapped["User | None"] = relationship(back_populates="audit_logs")


Index("ix_audit_ts_action", AuditLog.timestamp, AuditLog.action)


class AppSetting(Base):
    """Platform settings persisted in DB (mutable at runtime via Settings API)."""
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


# ---------------------------------------------------------------- scan results (red team)

class NetworkScan(Base):
    __tablename__ = "network_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target: Mapped[str] = mapped_column(String(120), index=True)
    scanner: Mapped[str] = mapped_column(String(40), default="nmap")      # nmap|builtin
    status: Mapped[str] = mapped_column(String(20), default="running", index=True)
    ports_found: Mapped[int] = mapped_column(Integer, default=0)
    started_by: Mapped[str] = mapped_column(String(120), default="unknown")
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
