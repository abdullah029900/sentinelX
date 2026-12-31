"""Security reporting API: generate (pdf/csv/json), list, download."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import CurrentUser, RequireAnalyst
from ..database import get_db
from ..models import Report, User
from ..schemas import ReportOut, ReportRequest
from ..services import report_service

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("")
def list_reports(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                 limit: int = Query(50, ge=1, le=200)):
    reports = db.execute(select(Report).order_by(Report.created_at.desc()).limit(limit)).scalars().all()
    items = []
    for r in reports:
        out = ReportOut.model_validate(r).model_dump()
        params = r.params or {}
        out["size"] = params.get("size") or (len(r.content.encode()) if r.content else None)
        out["file_name"] = params.get("file_name") or f"report_{r.id}.{r.format}"
        items.append(out)
    return {"items": items}


@router.post("/generate")
def generate(body: ReportRequest, user: Annotated[User, RequireAnalyst],
             db: Annotated[Session, Depends(get_db)]):
    rep = report_service.create_report(
        db, body.report_type, body.format, body.days, body.title, user.email)
    audit.record(db, "report_generated", user=user,
                 resource=f"{body.report_type}:{rep.format}",
                 details={"report_id": rep.id, "days": body.days})
    db.commit()
    out = ReportOut.model_validate(rep).model_dump()
    out["size"] = (rep.params or {}).get("size")
    out["file_name"] = (rep.params or {}).get("file_name") or f"report_{rep.id}.{rep.format}"
    return out


@router.get("/{report_id}/download")
def download(report_id: int, user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    rep = db.get(Report, report_id)
    if rep is None:
        raise HTTPException(404, "Report not found")

    audit.record(db, "report_downloaded", user=user,
                 resource=f"{rep.report_type}:{rep.format}", details={"report_id": rep.id})
    db.commit()

    fname = (rep.params or {}).get("file_name") or f"sentinelx_{rep.report_type}_{rep.id}.{rep.format}"

    if rep.format == "pdf":
        path = Path(rep.file_path or "")
        if not path.exists():
            raise HTTPException(410, "PDF file no longer exists on disk")
        return Response(
            content=path.read_bytes(),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )
    if rep.format == "csv":
        return PlainTextResponse(rep.content or "", media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="{fname}"'})
    return JSONResponse(
        content=json.loads(rep.content) if rep.content else {},
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )
