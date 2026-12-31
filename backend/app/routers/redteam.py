"""Red Team API: reconnaissance, network assessment (nmap), web assessment.

AUTHORIZATION BOUNDARY — every endpoint verifies the target is explicitly
listed in AppSetting `authorized_targets` (admin-managed in Settings UI).
Non-authorized targets are rejected with 403 and the attempt is audited.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import CurrentUser, RequireEngineer
from ..database import get_db
from ..models import AppSetting, NetworkScan, User
from ..schemas import ReconRequest, ScanRequest, WebSecRequest
from ..services import recon_service, scanner, websec_service

router = APIRouter(prefix="/api/redteam", tags=["red-team"])


def _authorize(db: Session, user: User, target: str, action: str) -> None:
    if not scanner.is_target_authorized(db, target):
        audit.record(db, "unauthorized_scan_attempt", user=user, resource=target,
                     severity="critical", details={"action": action}, commit=True)
        raise HTTPException(
            status_code=403,
            detail="Target is not in the authorized targets list. "
                   "An administrator must explicitly authorize it in Settings before assessment.",
        )


@router.get("/targets")
def authorized_targets(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    row = db.get(AppSetting, "authorized_targets")
    targets = [t.strip() for t in (row.value if row else "").split(",") if t.strip()]
    return {
        "targets": targets,
        "nmap_available": scanner.nmap_available(),
        "note": ("nmap detected on host — full service/version scans available."
                 if scanner.nmap_available() else
                 "nmap is NOT installed on this host. Scans use the built-in TCP connect "
                 "scanner with port-based service inference (clearly labelled in results)."),
    }


@router.post("/recon")
async def recon(body: ReconRequest, user: Annotated[User, RequireEngineer],
                db: Annotated[Session, Depends(get_db)]):
    _authorize(db, user, body.target, "recon")
    result = await recon_service.recon(body.target)
    audit.record(db, "recon_run", user=user, resource=body.target, details={
        "ips": result.get("ips", [])[:5]})
    db.commit()
    return result


@router.post("/scan")
async def scan(body: ScanRequest, user: Annotated[User, RequireEngineer],
               db: Annotated[Session, Depends(get_db)]):
    _authorize(db, user, body.target, "network_scan")
    record = await scanner.execute_scan(db, body.target, body.ports, body.timeout, user.email)
    return {
        "id": record.id, "target": record.target, "scanner": record.scanner,
        "status": record.status, "ports_found": record.ports_found,
        "started_at": record.started_at, "finished_at": record.finished_at,
        "result": record.result,
    }


@router.get("/scans")
def scan_history(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                 limit: int = Query(20, ge=1, le=100)):
    scans = db.execute(select(NetworkScan).order_by(NetworkScan.started_at.desc())
                       .limit(limit)).scalars().all()
    return [{
        "id": s.id, "target": s.target, "scanner": s.scanner, "status": s.status,
        "ports_found": s.ports_found, "started_by": s.started_by,
        "started_at": s.started_at, "finished_at": s.finished_at,
        "result": s.result,
    } for s in scans]


@router.post("/websec")
async def websec(body: WebSecRequest, user: Annotated[User, RequireEngineer],
                 db: Annotated[Session, Depends(get_db)]):
    _authorize(db, user, body.target, "web_security_assessment")
    url = scanner.parse_http_url(body.target, body.use_https)
    result = await websec_service.assess(url)
    audit.record(db, "websec_run", user=user, resource=url, details={
        "findings": result.get("summary", {}) if result.get("summary") else
                    {"unreachable": True}})
    db.commit()
    return result
