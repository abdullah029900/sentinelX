"""Automation Center API: workflow catalog, run, config, execution history."""
from __future__ import annotations

import time
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import CurrentUser, RequireAnalyst, require_role
from ..database import get_db
from ..models import AutomationRun, AutomationTask, User
from ..schemas import AutomationConfigUpdate, AutomationRunOut, AutomationTaskOut
from ..services import automations

router = APIRouter(prefix="/api/automation", tags=["automation"])


def _role_allowed(user_role: str, min_role: str) -> bool:
    order = {"viewer": 0, "soc_analyst": 1, "security_engineer": 2, "administrator": 3}
    return order.get(user_role, 0) >= order.get(min_role, 1)


@router.get("")
def list_tasks(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    tasks = db.execute(select(AutomationTask).order_by(AutomationTask.id)).scalars().all()
    return {"tasks": [AutomationTaskOut.model_validate(t).model_dump() for t in tasks]}


@router.get("/{task_key}/history")
def task_history(task_key: str, user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                 limit: int = Query(20, ge=1, le=100)):
    task = db.execute(select(AutomationTask).where(AutomationTask.key == task_key)).scalar_one_or_none()
    if task is None:
        raise HTTPException(404, "Unknown automation task")
    runs = (db.execute(select(AutomationRun).where(AutomationRun.task_id == task.id)
            .order_by(AutomationRun.started_at.desc()).limit(limit)).scalars().all())
    return [AutomationRunOut.model_validate(r).model_dump() for r in runs]


@router.put("/{task_key}/config")
def update_config(task_key: str, body: AutomationConfigUpdate,
                  user: Annotated[User, Depends(require_role("administrator", "security_engineer"))],
                  db: Annotated[Session, Depends(get_db)]):
    task = db.execute(select(AutomationTask).where(AutomationTask.key == task_key)).scalar_one_or_none()
    if task is None:
        raise HTTPException(404, "Unknown automation task")
    task.config = {**(task.config or {}), **body.config}
    audit.record(db, "automation_config_updated", user=user, resource=task_key,
                 details={"config": body.config})
    db.commit()
    db.refresh(task)
    return AutomationTaskOut.model_validate(task).model_dump()


@router.post("/{task_key}/run")
def run_task(task_key: str, user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    """Execute a predefined automation workflow (validated operations only)."""
    task = db.execute(select(AutomationTask).where(AutomationTask.key == task_key)).scalar_one_or_none()
    if task is None:
        raise HTTPException(404, "Unknown automation task")

    if not _role_allowed(user.role, task.min_role):
        raise HTTPException(403, f"Role '{user.role}' cannot run this workflow "
                                 f"(requires at least '{task.min_role}')")

    run = AutomationRun(task_id=task.id, status="running", trigger="manual",
                        triggered_by=user.email)
    db.add(run)
    db.flush()

    task.last_status = "running"
    task.last_run_id = run.id
    db.commit()

    started = time.perf_counter()
    try:
        result = automations.execute(db, task_key, task.config or {})
        elapsed = round(time.perf_counter() - started, 3)
        run.status = "success"
        run.result = {"output": result}
        task.last_status = "success"
    except Exception as e:  # noqa: BLE001 — errors are captured for the history view
        elapsed = round(time.perf_counter() - started, 3)
        run.status = "error"
        run.error = f"{e.__class__.__name__}: {e}"[:1000]
        task.last_status = "error"
    finally:
        run.execution_time = elapsed
        from datetime import datetime as _dt
        run.finished_at = _dt.utcnow()

    audit.record(db, "automation_run", user=user, resource=task_key,
                 details={"run_id": run.id, "status": run.status, "seconds": elapsed})
    db.commit()
    db.refresh(run)
    return AutomationRunOut.model_validate(run).model_dump()


@router.get("/history/all")
def all_history(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                status_filter: Optional[str] = Query(None, alias="status"),
                page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100)):
    stmt = select(AutomationRun)
    if status_filter:
        stmt = stmt.where(AutomationRun.status == status_filter)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    runs = (db.execute(stmt.order_by(AutomationRun.started_at.desc())
            .offset((page - 1) * page_size).limit(page_size)).scalars().all())
    task_names = {t.id: t.name for t in db.execute(select(AutomationTask)).scalars()}
    return {
        "items": [{**AutomationRunOut.model_validate(r).model_dump(),
                   "task_name": task_names.get(r.task_id, "unknown")} for r in runs],
        "total": total, "page": page, "page_size": page_size,
    }
