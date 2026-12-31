"""Audit logs & platform settings API (administrator-oriented)."""
from __future__ import annotations

import shutil
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import CurrentUser, RequireAdmin, require_role
from ..config import get_settings
from ..database import get_db
from ..models import AppSetting, AuditLog, User
from ..schemas import SettingsUpdate
from ..services import detection_engine, threat_intel

router = APIRouter(prefix="/api/admin", tags=["admin"])


# ---------------------------------------------------------------- audit logs

@router.get("/audit-logs")
def audit_logs(
    user: Annotated[User, RequireAdmin],
    db: Annotated[Session, Depends(get_db)],
    q: str = "",
    action: Optional[str] = None,
    user_email: Optional[str] = Query(None, alias="user"),
    severity: Optional[str] = None,
    page: int = Query(1, ge=1), page_size: int = Query(30, ge=1, le=200),
):
    from sqlalchemy import or_
    stmt = select(AuditLog)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(AuditLog.resource.ilike(like), AuditLog.action.ilike(like),
                              AuditLog.user_email.ilike(like)))
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if user_email:
        stmt = stmt.where(AuditLog.user_email == user_email)
    if severity:
        stmt = stmt.where(AuditLog.severity == severity)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    logs = (db.execute(stmt.order_by(AuditLog.timestamp.desc())
            .offset((page - 1) * page_size).limit(page_size)).scalars().all())
    actions = [a for (a,) in db.execute(select(AuditLog.action).distinct())]
    return {
        "items": [{
            "id": l.id, "timestamp": l.timestamp, "user_email": l.user_email,
            "action": l.action, "resource": l.resource, "severity": l.severity,
            "details": l.details,
        } for l in logs],
        "total": total, "page": page, "page_size": page_size,
        "actions": sorted(actions),
    }


# ---------------------------------------------------------------- settings

@router.get("/settings")
def get_platform_settings(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    s = get_settings()
    row = db.get(AppSetting, "authorized_targets")
    auth_targets = row.value if row else ",".join(s.authorized_target_list)
    thresholds = detection_engine.get_thresholds(db)
    integrations = threat_intel.integration_status()
    from ..services.scheduler import scheduler_config
    return {
        "environment": s.environment,
        "authorized_targets": auth_targets,
        "detection_thresholds": thresholds,
        "scheduler": scheduler_config(db),
        "integrations": {
            "virustotal": {
                "configured": integrations["virustotal"]["configured"],
                "key_preview": ("••••" + s.virustotal_api_key[-4:]) if s.virustotal_api_key else "",
            },
            "abuseipdb": {
                "configured": integrations["abuseipdb"]["configured"],
                "key_preview": ("••••" + s.abuseipdb_api_key[-4:]) if s.abuseipdb_api_key else "",
            },
        },
        "nmap_available": shutil.which("nmap") is not None,
    }


@router.put("/settings")
def update_settings(body: SettingsUpdate, admin: Annotated[User, RequireAdmin],
                    db: Annotated[Session, Depends(get_db)]):
    changed = []

    def set_key(key: str, value: str):
        row = db.get(AppSetting, key)
        if row is None:
            db.add(AppSetting(key=key, value=value))
        else:
            row.value = value

    if body.authorized_targets is not None:
        targets = [t.strip() for t in body.authorized_targets.split(",") if t.strip()]
        set_key("authorized_targets", ",".join(targets))
        changed.append("authorized_targets")

    if body.detection_thresholds is not None:
        current = detection_engine.get_thresholds(db)
        for k, v in body.detection_thresholds.items():
            if k in current and isinstance(v, int) and v > 0:
                set_key(k, str(v))
        changed.append("detection_thresholds")

    if body.fim_directories is not None:
        set_key("fim_directories", body.fim_directories)
        changed.append("fim_directories")

    if body.virustotal_api_key is not None and body.virustotal_api_key.strip():
        set_key("virustotal_api_key", body.virustotal_api_key.strip())
        changed.append("virustotal_api_key")
    if body.abuseipdb_api_key is not None and body.abuseipdb_api_key.strip():
        set_key("abuseipdb_api_key", body.abuseipdb_api_key.strip())
        changed.append("abuseipdb_api_key")

    # background scheduler (takes effect on the next ~30s config read)
    if body.scheduler_enabled is not None:
        set_key("scheduler_enabled", "true" if body.scheduler_enabled else "false")
        changed.append("scheduler_enabled")
    if body.detection_interval_minutes is not None:
        set_key("detection_interval_minutes", str(max(1, min(body.detection_interval_minutes, 10080))))
        changed.append("detection_interval_minutes")
    if body.fim_verify_interval_minutes is not None:
        set_key("fim_verify_interval_minutes", str(max(1, min(body.fim_verify_interval_minutes, 10080))))
        changed.append("fim_verify_interval_minutes")

    audit.record(db, "settings_updated", user=admin, severity="medium",
                 details={"changed": changed})
    db.commit()
    return {"changed": changed}
