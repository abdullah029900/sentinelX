"""Threat detection & alert management API."""
from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..auth import CurrentUser, RequireAnalyst
from ..database import get_db
from ..models import Alert, User
from ..schemas import AlertOut
from ..services import detection_engine
from ..services.detection_engine import persist_findings, run_all_rules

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
    """Evaluate all detection rules and persist Alerts for new findings.

    Same code path the background scheduler uses (trigger: manual).
    """
    findings = run_all_rules(db, window_minutes=window_minutes)
    return persist_findings(db, window_minutes, findings,
                            triggered_by="manual", user=user)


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
    from .. import audit
    audit.record(db, "alert_status_changed", user=user, resource=f"alert:{alert_id}",
                 details={"from": previous, "to": body["status"]})
    db.commit()
    return AlertOut.model_validate(alert).model_dump()
