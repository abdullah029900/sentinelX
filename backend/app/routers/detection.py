"""Threat detection & alert management API."""
from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import CurrentUser, RequireAnalyst
from ..database import get_db
from ..models import Alert, Incident, SecurityEvent, User
from ..schemas import AlertOut
from ..services import detection_engine

router = APIRouter(prefix="/api/detection", tags=["detection"])


@router.get("/rules")
def list_rules(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    """Detection rule catalog with the *effective* thresholds in use."""
    th = detection_engine.get_thresholds(db)
    rules = []
    for r in detection_engine.DETECTION_RULES:
        rules.append({
            "id": r["id"], "name": r["name"],
            "threshold": th.get(r["threshold_key"]) if r["threshold_key"] else None,
        })
    return {"rules": rules, "thresholds": th,
            "disclaimer": "Heuristic rules surface indicators of suspicious activity — "
                          "they do not constitute definitive attack attribution."}


@router.post("/run")
def run_detection(user: Annotated[User, RequireAnalyst], db: Annotated[Session, Depends(get_db)],
                  window_minutes: int = Query(60, ge=5, le=10080)):
    """Evaluate all detection rules and persist Alerts for new findings."""
    findings = detection_engine.run_all_rules(db, window_minutes=window_minutes)

    # de-duplicate against currently-open alerts with the same rule + title
    open_alerts = db.execute(select(Alert).where(Alert.status == "open")).scalars().all()
    open_keys = {(a.rule_id, a.title) for a in open_alerts}

    created_alerts = 0
    created_incidents = 0
    for f in findings:
        if (f["rule_id"], f["title"]) in open_keys:
            continue
        event_id = f["event_ids"][0] if f["event_ids"] else None
        alert = Alert(
            event_id=event_id, rule_id=f["rule_id"], title=f["title"],
            severity=f["severity"], description=f["description"],
        )
        db.add(alert)
        db.flush()
        created_alerts += 1
        # critical findings open an incident automatically
        if f["severity"] in ("critical", "high"):
            count = db.execute(select(func.count()).select_from(Incident)).scalar_one()
            inc = Incident(
                incident_ref=f"INC-{count + 1:04d}",
                title=f"[detection] {f['title']}",
                description=f"Auto-created by detection rule '{f['rule_id']}'.\n{f['description']}",
                severity=f["severity"], source="detection",
            )
            db.add(inc)
            created_incidents += 1

    audit.record(db, "detection_run", user=user, details={
        "window_minutes": window_minutes, "findings": len(findings),
        "alerts": created_alerts, "incidents": created_incidents})
    db.commit()
    return {
        "window_minutes": window_minutes,
        "findings": len(findings),
        "new_alerts": created_alerts,
        "new_incidents": created_incidents,
    }


@router.get("/alerts")
def list_alerts(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                status_filter: Optional[str] = Query(None, alias="status",
                                                   pattern="^(open|acknowledged|resolved)$"),
                severity: Optional[str] = Query(None, pattern="^(critical|high|medium|low|info)$"),
                q: str = "",
                page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=200)):
    stmt = select(Alert)
    if status_filter:
        stmt = stmt.where(Alert.status == status_filter)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(Alert.title.ilike(like) | Alert.description.ilike(like))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    items = (db.execute(stmt.order_by(Alert.created_at.desc())
            .offset((page - 1) * page_size).limit(page_size)).scalars().all())
    return {
        "items": [AlertOut.model_validate(a).model_dump() for a in items],
        "total": total, "page": page, "page_size": page_size,
    }


@router.patch("/alerts/{alert_id}")
def update_alert(alert_id: int, body: dict,
                 user: Annotated[User, RequireAnalyst],
                 db: Annotated[Session, Depends(get_db)]):
    """Acknowledge / resolve an alert."""
    if body.get("status") not in ("acknowledged", "resolved", "open"):
        raise HTTPException(400, "Invalid alert status")
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    previous = alert.status
    alert.status = body["status"]
    audit.record(db, "alert_status_changed", user=user, resource=f"alert:{alert_id}",
                 details={"from": previous, "to": body["status"]})
    db.commit()
    return AlertOut.model_validate(alert).model_dump()
