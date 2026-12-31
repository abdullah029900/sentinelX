"""SOC Command Center dashboard API — all statistics computed from the DB."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..auth import CurrentUser, RequireViewer
from ..database import get_db
from ..models import (
    Alert, AutomationRun, AuditLog, Incident, MonitoredAsset, SecurityEvent,
)

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


def _since(hours: float) -> datetime:
    return datetime.utcnow() - timedelta(hours=hours)


@router.get("/stats")
def stats(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
          window: float = Query(24, ge=1, le=720, description="analysis window in hours")):
    q = lambda stmt: db.execute(stmt).scalar_one()  # noqa: E731
    since = _since(window)

    assets_total = q(select(func.count()).select_from(MonitoredAsset))
    assets_online = q(select(func.count()).select_from(MonitoredAsset)
                      .where(MonitoredAsset.status == "online"))
    assets_warning = q(select(func.count()).select_from(MonitoredAsset)
                       .where(MonitoredAsset.status.in_(["warning", "critical"])))

    open_alerts = q(select(func.count()).select_from(Alert).where(Alert.status == "open"))
    alerts_24h = q(select(func.count()).select_from(Alert).where(Alert.created_at >= _since(24)))
    critical_open = q(select(func.count()).select_from(Alert)
                      .where(Alert.status == "open", Alert.severity.in_(["critical", "high"])))

    incidents_open = q(select(func.count()).select_from(Incident)
                       .where(Incident.status.in_(["new", "investigating", "contained"])))
    incidents_critical = q(select(func.count()).select_from(Incident)
                            .where(Incident.severity.in_(["critical", "high"]),
                                   Incident.status.in_(["new", "investigating", "contained"])))
    incidents_resolved = q(select(func.count()).select_from(Incident)
                            .where(Incident.status.in_(["resolved", "closed"])))

    failed_24h = q(select(func.count()).select_from(SecurityEvent)
                   .where(SecurityEvent.event_type.in_(["auth_failed", "auth_invalid_user"]),
                          SecurityEvent.timestamp >= _since(24)))
    suspicious_ips = q(select(func.count(func.distinct(SecurityEvent.source_ip))).select_from(SecurityEvent)
                       .where(SecurityEvent.event_type.in_(["auth_failed", "auth_invalid_user"]),
                              SecurityEvent.source_ip.is_not(None)))
    events_window = q(select(func.count()).select_from(SecurityEvent)
                       .where(SecurityEvent.timestamp >= since))

    return {
        "window_hours": window,
        "monitored_systems": assets_total,
        "systems_online": assets_online,
        "systems_degraded": assets_warning,
        "system_health_pct": round(100 * assets_online / assets_total, 1) if assets_total else None,
        "active_alerts": open_alerts,
        "alerts_last_24h": alerts_24h,
        "critical_open_alerts": critical_open,
        "critical_incidents": incidents_critical,
        "open_incidents": incidents_open,
        "resolved_incidents": incidents_resolved,
        "failed_logins_24h": failed_24h,
        "suspicious_ips": suspicious_ips,
        "events_in_window": events_window,
        "generated_at": datetime.utcnow().isoformat() + "Z",
    }


@router.get("/events-timeline")
def events_timeline(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                    hours: int = Query(24, ge=1, le=720)):
    """Event counts bucketed per hour, split by severity band."""
    since = _since(hours)
    rows = db.execute(
        select(SecurityEvent.timestamp, SecurityEvent.severity)
        .where(SecurityEvent.timestamp >= since)
    ).all()
    buckets: dict[str, Counter] = {}
    for ts, sev in rows:
        key = ts.replace(minute=0, second=0, microsecond=0).isoformat()
        buckets.setdefault(key, Counter())[sev] += 1
    series = []
    for key in sorted(buckets):
        c = buckets[key]
        series.append({
            "timestamp": key,
            "critical": c.get("critical", 0) + c.get("high", 0),
            "medium": c.get("medium", 0),
            "low": c.get("low", 0) + c.get("info", 0),
            "total": sum(c.values()),
        })
    return {"hours": hours, "series": series}


@router.get("/severity-distribution")
def severity_distribution(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                           hours: int = Query(24, ge=1, le=720)):
    since = _since(hours)
    rows = db.execute(
        select(SecurityEvent.severity, func.count())
        .where(SecurityEvent.timestamp >= since)
        .group_by(SecurityEvent.severity)
    ).all()
    return [{"severity": sev, "count": n} for sev, n in rows]


@router.get("/failed-auth")
def failed_auth(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                hours: int = Query(24, ge=1, le=720)):
    """Failed authentication attempts over time + top offending sources."""
    since = _since(hours)
    rows = db.execute(
        select(SecurityEvent.timestamp, SecurityEvent.source_ip)
        .where(SecurityEvent.event_type.in_(["auth_failed", "auth_invalid_user"]),
               SecurityEvent.timestamp >= since)
    ).all()
    per_hour: Counter = Counter(ts.replace(minute=0, second=0, microsecond=0).isoformat() for ts, _ in rows)
    per_ip: Counter = Counter(ip or "unknown" for _, ip in rows)
    return {
        "hours": hours,
        "total": len(rows),
        "series": [{"timestamp": k, "count": v} for k, v in sorted(per_hour.items())],
        "top_sources": [{"ip": ip, "count": n} for ip, n in per_ip.most_common(8)],
    }


@router.get("/alert-activity")
def alert_activity(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                   hours: int = Query(48, ge=1, le=720)):
    since = _since(hours)
    rows = db.execute(
        select(Alert.created_at, Alert.severity)
        .where(Alert.created_at >= since)
    ).all()
    per_hour: dict[str, Counter] = {}
    for ts, sev in rows:
        key = ts.replace(minute=0, second=0, microsecond=0).isoformat()
        per_hour.setdefault(key, Counter())[sev] += 1
    return {"hours": hours,
            "series": [{"timestamp": k, **{s: c.get(s, 0) for s in ("critical", "high", "medium", "low", "info")}}
                       for k, c in sorted(per_hour.items())]}


@router.get("/recent-incidents")
def recent_incidents(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                     limit: int = Query(8, ge=1, le=50)):
    incidents = db.execute(select(Incident).order_by(Incident.updated_at.desc()).limit(limit)).scalars().all()
    return [{
        "id": i.id, "ref": i.incident_ref, "title": i.title, "severity": i.severity,
        "status": i.status, "detected_at": i.detected_at, "updated_at": i.updated_at,
    } for i in incidents]


@router.get("/system-status")
def system_status(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    assets = db.execute(select(MonitoredAsset).order_by(MonitoredAsset.last_seen.desc()).limit(20)).scalars().all()
    return [{
        "id": a.id, "hostname": a.hostname, "ip_address": a.ip_address,
        "operating_system": a.operating_system, "status": a.status, "last_seen": a.last_seen,
    } for a in assets]


@router.get("/activity-feed")
def activity_feed(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                  limit: int = Query(30, ge=1, le=200)):
    """Live SOC activity feed: recent events with investigation status."""
    events = db.execute(
        select(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(limit)
    ).scalars().all()
    return [{
        "id": e.id, "timestamp": e.timestamp, "source": e.source, "category": e.category,
        "event_type": e.event_type, "severity": e.severity, "description": e.description,
        "investigation": e.investigation,
    } for e in events]


@router.get("/analyst-activity")
def analyst_activity(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                     limit: int = Query(10, ge=1, le=50)):
    logs = db.execute(select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit)).scalars().all()
    return [{
        "id": a.id, "timestamp": a.timestamp, "user": a.user_email, "action": a.action,
        "resource": a.resource, "severity": a.severity,
    } for a in logs]


@router.get("/automation-status")
def automation_status(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    runs = db.execute(select(AutomationRun).order_by(AutomationRun.started_at.desc()).limit(6)).scalars().all()
    return [{
        "id": r.id, "task_id": r.task_id, "status": r.status, "started_at": r.started_at,
        "execution_time": r.execution_time, "trigger": r.trigger, "triggered_by": r.triggered_by,
    } for r in runs]
