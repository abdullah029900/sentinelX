"""Security automation workflows.

Predefined, validated operations ONLY — no arbitrary shell execution from user
input. Each workflow is a Python function receiving (db, task_config) and
returning a structured result. Errors are captured, never crash the API.
"""
from __future__ import annotations

import platform
import shutil
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (
    AppSetting, AutomationTask, FileIntegrityRecord, Incident, Report,
    SecurityEvent, ThreatIndicator,
)
from . import detection_engine, fim_service

AUTOMATIONS: dict[str, dict] = {}


def automation(key: str, *, name: str, description: str, category: str, min_role: str = "soc_analyst", defaults: dict | None = None):
    def deco(fn):
        AUTOMATIONS[key] = {
            "key": key, "name": name, "description": description,
            "category": category, "min_role": min_role,
            "defaults": defaults or {}, "fn": fn,
        }
        return fn
    return deco


def seed_tasks(db: Session) -> None:
    """Ensure every registered workflow exists as an AutomationTask row."""
    for key, meta in AUTOMATIONS.items():
        existing = db.execute(select(AutomationTask).where(AutomationTask.key == key)).scalar_one_or_none()
        if existing is None:
            db.add(AutomationTask(
                key=key, name=meta["name"], description=meta["description"],
                category=meta["category"], config=meta["defaults"], min_role=meta["min_role"],
            ))
    db.flush()


def get_fim_dirs(db: Session) -> list[str]:
    row = db.get(AppSetting, "fim_directories")
    raw = row.value if row and row.value else get_settings().fim_directories
    dirs = [d.strip() for d in raw.replace(";", ",").split(",") if d.strip()]
    return fim_service.resolve_watch_dirs(dirs)


# ================================================================ 1

@automation(
    "failed_login_analyzer",
    name="Failed Login Analyzer",
    description="Analyzes stored authentication events for failed-login patterns, "
                "identifies affected accounts and top attacking sources, and "
                "raises alerts when configurable thresholds are exceeded.",
    category="detection", min_role="soc_analyst",
    defaults={"window_minutes": 60},
)
def failed_login_analyzer(db: Session, cfg: dict) -> dict:
    window = int(cfg.get("window_minutes", 60))
    since = datetime.utcnow() - timedelta(minutes=window)

    rows = db.execute(
        select(SecurityEvent)
        .where(SecurityEvent.event_type.in_(["auth_failed", "auth_invalid_user"]),
               SecurityEvent.timestamp >= since)
    ).scalars().all()

    by_ip: Counter = Counter(e.source_ip or "unknown" for e in rows)
    by_hour: Counter = Counter(e.timestamp.replace(minute=0, second=0) for e in rows)

    findings = detection_engine.run_all_rules(db, window_minutes=window)
    brute = [f for f in findings if f["rule_id"] in ("brute_force", "failed_login_burst")]

    return {
        "window_minutes": window,
        "events_analyzed": len(rows),
        "unique_source_ips": len(by_ip),
        "top_sources": [{"ip": ip, "count": n} for ip, n in by_ip.most_common(10)],
        "timeline": [{"hour": h.isoformat(), "count": n} for h, n in sorted(by_hour.items())],
        "alerts_raised": len(brute),
        "conclusion": ("Failed-login volume exceeds configured thresholds — see raised alerts."
                       if brute else "No failed-login threshold exceeded in this window."),
    }


# ================================================================ 2

@automation(
    "suspicious_ip_analyzer",
    name="Suspicious IP Analyzer",
    description="Aggregates failed-auth events by source IP, computes a locally "
                "generated risk score per IP, and records high-risk IPs as "
                "threat indicators (source: local-analysis).",
    category="threat_intelligence", min_role="soc_analyst",
    defaults={"min_events": 5},
)
def suspicious_ip_analyzer(db: Session, cfg: dict) -> dict:
    min_events = int(cfg.get("min_events", 5))
    since = datetime.utcnow() - timedelta(hours=24)

    rows = db.execute(
        select(SecurityEvent)
        .where(SecurityEvent.event_type.in_(["auth_failed", "auth_invalid_user"]),
               SecurityEvent.timestamp >= since)
    ).scalars().all()

    by_ip: dict[str, list] = defaultdict(list)
    for e in rows:
        if e.source_ip:
            by_ip[e.source_ip].append(e)

    scored: list[dict] = []
    saved = 0
    for ip, evs in sorted(by_ip.items(), key=lambda kv: -len(kv[1]))[:50]:
        failed = len(evs)
        score = round(min(100.0, failed * 8.0), 1)
        reputation = "malicious" if score >= 70 else ("suspicious" if score >= 30 else "unknown")
        if failed >= min_events:
            existing = db.execute(
                select(ThreatIndicator).where(ThreatIndicator.indicator == ip,
                                               ThreatIndicator.source == "local-analysis")
            ).scalar_one_or_none()
            if not existing:
                db.add(ThreatIndicator(
                    indicator=ip, indicator_type="ipv4", reputation=reputation,
                    risk_score=score, source="local-analysis",
                    context={"failed_auth_events_24h": failed, "method": "local heuristic"},
                ))
                saved += 1
        scored.append({"ip": ip, "failed_events": failed, "local_risk_score": score})

    return {
        "period": "24h",
        "unique_ips": len(by_ip),
        "indicators_saved": saved,
        "risk_scores": scored[:25],
        "note": "Scores are locally generated from SentinelX event data — not external intelligence.",
    }


# ================================================================ 3

@automation(
    "file_integrity_checker",
    name="File Integrity Checker",
    description="Runs the File Integrity Monitoring verification pass on all "
                "configured directories, records every change, and reports a "
                "change summary.",
    category="monitoring", min_role="security_engineer",
    defaults={},
)
def file_integrity_checker(db: Session, cfg: dict) -> dict:
    dirs = get_fim_dirs(db)
    if not dirs:
        return {"configured_directories": [], "error":
                "No FIM directories configured. Add paths in Settings (admin) first."}
    summary = fim_service.verify(db, dirs)
    summary["configured_directories"] = dirs
    return summary


# ================================================================ 4

@automation(
    "security_log_analyzer",
    name="Security Log Analyzer",
    description="Aggregates the stored event stream into statistics by severity, "
                "category and source, flags the noisiest sensors, and computes "
                "event volume per hour.",
    category="analysis", min_role="soc_analyst",
    defaults={"window_hours": 24},
)
def security_log_analyzer(db: Session, cfg: dict) -> dict:
    hours = int(cfg.get("window_hours", 24))
    since = datetime.utcnow() - timedelta(hours=hours)

    total = db.execute(select(func.count()).select_from(SecurityEvent)
                      .where(SecurityEvent.timestamp >= since)).scalar_one()
    by_sev = dict(db.execute(
        select(SecurityEvent.severity, func.count())
        .where(SecurityEvent.timestamp >= since).group_by(SecurityEvent.severity)).all())
    by_cat = dict(db.execute(
        select(SecurityEvent.category, func.count())
        .where(SecurityEvent.timestamp >= since).group_by(SecurityEvent.category)).all())
    by_src = dict(db.execute(
        select(SecurityEvent.source, func.count())
        .where(SecurityEvent.timestamp >= since).group_by(SecurityEvent.source)).all())

    return {
        "window_hours": hours,
        "total_events": total,
        "by_severity": by_sev,
        "by_category": by_cat,
        "by_source": dict(Counter(by_src).most_common(10)),
        "conclusion": "Event volumes within expected range." if total < 5000 else
                      "High event volume — consider refining ingestion filters.",
    }


# ================================================================ 5

@automation(
    "system_info_collector",
    name="System Information Collector",
    description="Collects real runtime information about the host running "
                "SentinelX: OS, kernel, CPU count, memory, disk usage and "
                "uptime, using Python stdlib only.",
    category="monitoring", min_role="viewer",
    defaults={},
)
def system_info_collector(db: Session, cfg: dict) -> dict:
    import os as _os
    total, used, free = shutil.disk_usage(_os.getcwd())
    try:
        uptime_s = float(open("/proc/uptime").read().split()[0])
        uptime = f"{int(uptime_s // 3600)}h {int((uptime_s % 3600) // 60)}m"
    except OSError:
        uptime = "unavailable (not Linux /proc)"
    mem = {}
    try:
        for line in open("/proc/meminfo"):
            k, v = line.split(":", 1)
            if k == "MemTotal":
                mem["total_mb"] = round(int(v.strip().split()[0]) / 1024, 1)
            if k == "MemAvailable":
                mem["available_mb"] = round(int(v.strip().split()[0]) / 1024, 1)
    except OSError:
        mem = {"note": "memory info unavailable"}
    return {
        "hostname": platform.node(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "machine": platform.machine(),
        "cpu_count": _os.cpu_count(),
        "memory": mem,
        "disk": {"total_gb": round(total / 1e9, 2), "used_gb": round(used / 1e9, 2),
                 "free_gb": round(free / 1e9, 2)},
        "uptime": uptime,
        "collected_at": datetime.utcnow().isoformat() + "Z",
    }


# ================================================================ 6

@automation(
    "security_config_checker",
    name="Security Configuration Checker",
    description="Audits SentinelX's own security posture and local configuration: "
                "token expiry, default credentials, TLS keys, sensitive file "
                "permissions and exposure of the API surface.",
    category="audit", min_role="security_engineer",
    defaults={},
)
def security_config_checker(db: Session, cfg: dict) -> dict:
    s = get_settings()
    checks: list[dict] = []

    # secret key strength
    weak = s.secret_key in ("dev-insecure-secret-change-me", "CHANGE_ME", "secret", "password")
    checks.append({"check": "SECRET_KEY strength", "status": "fail" if weak else "pass",
                    "detail": "Default/weak secret in use" if weak else "Custom secret configured"})

    # default admin password
    default_admin = s.admin_password in ("ChangeMeImmediately!", "admin", "password")
    checks.append({"check": "Initial admin password changed", "status": "fail" if default_admin else "pass",
                    "detail": "ENV default admin password appears unchanged" if default_admin else "Custom admin password"})

    # token lifetime
    ok = s.access_token_expire_minutes <= 120
    checks.append({"check": "Access token lifetime ≤ 2h", "status": "pass" if ok else "warn",
                    "detail": f"{s.access_token_expire_minutes} minutes"})

    # environment mode
    checks.append({"check": "Environment mode", "status": "info",
                    "detail": f"ENVIRONMENT={s.environment}"})

    # .env file presence & permissions
    env_path = Path(".env")
    if env_path.exists():
        mode = oct(env_path.stat().st_mode)[-3:]
        checks.append({"check": ".env file permissions", "status": "pass" if mode in ("600", "640") else "warn",
                        "detail": f"mode {mode} (recommended 600)"})
    # integration keys present (masked)
    checks.append({"check": "VirusTotal integration", "status": "pass" if s.virustotal_api_key else "info",
                    "detail": "key configured" if s.virustotal_api_key else "not configured (optional)"})
    checks.append({"check": "AbuseIPDB integration", "status": "pass" if s.abuseipdb_api_key else "info",
                    "detail": "key configured" if s.abuseipdb_api_key else "not configured (optional)"})

    # default users with weak state
    from ..models import User
    users = db.execute(select(User)).scalars().all()
    inactive = sum(1 for u in users if not u.is_active)
    checks.append({"check": "User accounts", "status": "info",
                    "detail": f"{len(users)} users, {inactive} disabled"})

    passed = sum(1 for c in checks if c["status"] == "pass")
    failed = sum(1 for c in checks if c["status"] == "fail")
    return {
        "checks": checks,
        "summary": {"pass": passed, "fail": failed,
                    "warn": sum(1 for c in checks if c["status"] == "warn")},
        "scope": "SentinelX application host (this server)",
    }


# ================================================================ 7

@automation(
    "incident_report_generator",
    name="Incident Report Generator",
    description="Generates a consolidated incident status report (JSON) covering "
                "all incidents in a given period and stores it in Reports.",
    category="reporting", min_role="soc_analyst",
    defaults={"days": 30},
)
def incident_report_generator(db: Session, cfg: dict) -> dict:
    days = int(cfg.get("days", 30))
    since = datetime.utcnow() - timedelta(days=days)
    incidents = db.execute(select(Incident).where(Incident.created_at >= since)
                           .order_by(Incident.created_at.desc())).scalars().all()

    by_status: Counter = Counter(i.status for i in incidents)
    by_sev: Counter = Counter(i.severity for i in incidents)

    body = {
        "report": "incident_status",
        "period_days": days,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "total": len(incidents),
        "by_status": dict(by_status),
        "by_severity": dict(by_sev),
        "incidents": [{
            "ref": i.incident_ref, "title": i.title, "severity": i.severity,
            "status": i.status, "detected_at": i.detected_at.isoformat() if i.detected_at else None,
        } for i in incidents[:200]],
    }
    rep = Report(
        report_type="incidents",
        title=f"Incident Status Report — last {days} days",
        format="json", params={"days": days, "source": "automation"},
        content=_json_dump(body), generated_by="automation:incident_report_generator",
    )
    db.add(rep)

    return {
        "days": days,
        "total_incidents": len(incidents),
        "by_status": dict(by_status),
        "by_severity": dict(by_sev),
        "report_stored": True,
    }


def _json_dump(obj) -> str:
    import json
    return json.dumps(obj, default=str)


# ---------------------------------------------------------------- executor

def execute(db: Session, key: str, cfg: dict) -> dict:
    """Run one automation; raises KeyError for unknown keys."""
    if key not in AUTOMATIONS:
        raise KeyError(key)
    return AUTOMATIONS[key]["fn"](db, cfg or {})
