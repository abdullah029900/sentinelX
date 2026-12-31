"""File Integrity Monitoring API."""
from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import CurrentUser, RequireEngineer, RequireViewer
from ..database import get_db
from ..models import AppSetting, FileIntegrityRecord, User
from ..schemas import FimRecordOut, FimWatchRequest
from ..services import fim_service
from ..services.automations import get_fim_dirs

router = APIRouter(prefix="/api/fim", tags=["file-integrity"])


def _get_setting(db: Session, key: str) -> str:
    row = db.get(AppSetting, key)
    return row.value if row else ""


@router.get("/config")
def get_config(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    raw = _get_setting(db, "fim_directories")
    dirs = [d.strip() for d in raw.replace(";", ",").split(",") if d.strip()]
    from ..config import get_settings
    if not dirs:
        dirs = [d.strip() for d in get_settings().fim_directories.replace(";", ",").split(",") if d.strip()]
    return {
        "configured_directories": dirs,
        "effective_directories": fim_service.resolve_watch_dirs(dirs),
        "nmap_note": None,
    }


@router.put("/config")
def set_config(body: FimWatchRequest, user: Annotated[User, RequireEngineer],
               db: Annotated[Session, Depends(get_db)]):
    raw = ";".join(body.directories)
    row = db.get(AppSetting, "fim_directories")
    if row is None:
        row = AppSetting(key="fim_directories", value=raw)
        db.add(row)
    else:
        row.value = raw
    audit.record(db, "fim_config_changed", user=user, details={"directories": body.directories})
    db.commit()
    effective = fim_service.resolve_watch_dirs(body.directories)
    return {
        "configured_directories": body.directories,
        "effective_directories": effective,
        "warning": "Some paths do not exist on this host and were skipped"
                   if len(effective) != len(body.directories) else None,
    }


@router.post("/baseline")
def create_baseline(user: Annotated[User, RequireEngineer], db: Annotated[Session, Depends(get_db)]):
    dirs = get_fim_dirs(db)
    if not dirs:
        return {"error": "No valid directories configured — set FIM paths first (Settings or PUT /api/fim/config)."}
    result = fim_service.baseline(db, dirs)
    audit.record(db, "fim_baseline_created", user=user, details=result)
    db.commit()
    return result


@router.post("/verify")
def verify(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    """Run integrity verification; record changes (SOC analysts can read/run)."""
    dirs = get_fim_dirs(db)
    if not dirs:
        return {"error": "No valid directories configured — set FIM paths first."}
    result = fim_service.verify(db, dirs)
    changes = result.pop("changes", [])
    result["recent_changes"] = changes[:20]
    audit.record(db, "fim_verify_run", user=user,
                 details={"modified": result.get("modified", 0), "created": result.get("created", 0),
                          "deleted": result.get("deleted", 0)})
    db.commit()
    return result


@router.get("/records")
def list_records(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                 change_type: Optional[str] = Query(None, pattern="^(baseline|modified|created|deleted|restored)$"),
                 page: int = Query(1, ge=1), page_size: int = Query(30, ge=1, le=200)):
    stmt = select(FileIntegrityRecord)
    if change_type:
        stmt = stmt.where(FileIntegrityRecord.change_type == change_type)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    items = (db.execute(stmt.order_by(FileIntegrityRecord.timestamp.desc())
             .offset((page - 1) * page_size).limit(page_size)).scalars().all())
    return {"items": [FimRecordOut.model_validate(r).model_dump() for r in items],
            "total": total, "page": page, "page_size": page_size}


@router.get("/stats")
def stats(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    return fim_service.stats(db)
