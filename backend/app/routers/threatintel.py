"""Threat intelligence API: indicator lookup, history, investigations."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import CurrentUser, RequireAnalyst
from ..database import get_db
from ..models import AppSetting, IntelInvestigation, ThreatIndicator, User
from ..schemas import IndicatorRequest, IndicatorOut, InvestigationCreate
from ..services import threat_intel

router = APIRouter(prefix="/api/intel", tags=["threat-intelligence"])


def _setting(db: Session, key: str) -> str | None:
    row = db.get(AppSetting, key)
    return ((row.value or "").strip() or None) if row else None


@router.get("/status")
def integration_status(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    base = threat_intel.integration_status()
    # DB-stored keys (set via Settings UI) take precedence over env
    if _setting(db, "virustotal_api_key"):
        base["virustotal"]["configured"] = True
    if _setting(db, "abuseipdb_api_key"):
        base["abuseipdb"]["configured"] = True
    return base


@router.post("/lookup")
async def lookup(body: IndicatorRequest, user: Annotated[User, RequireAnalyst],
                 db: Annotated[Session, Depends(get_db)]):
    """Investigate an indicator.

    Response clearly separates:
      - provider results (verifiable third-party reputation; only present when
        the integration is configured and the call actually succeeded)
      - local_risk (SentinelX-generated heuristic — not external intelligence)
    """
    value = body.value.strip()
    itype = threat_intel.classify_indicator(value)
    if itype is None:
        raise HTTPException(
            400, "Value is not a recognized indicator (IPv4 address, domain, URL, or file hash)")

    vt = await threat_intel.virustotal_lookup(value, itype, api_key=_setting(db, "virustotal_api_key"))
    abuse = await threat_intel.abuseipdb_lookup(value, api_key=_setting(db, "abuseipdb_api_key")) if itype == "ipv4" else {
        "status": "not_applicable", "provider": "abuseipdb",
        "message": "AbuseIPDB supports IPv4 only"}

    local = threat_intel.local_risk_assessment(db, value, itype)

    # combine reputations into an overall view (providers weighted first)
    reputations = []
    for r in (vt, abuse):
        if isinstance(r, dict) and r.get("status") == "ok" and r.get("reputation"):
            reputations.append(r["reputation"])
    overall = None
    if reputations:
        order = {"malicious": 0, "suspicious": 1, "clean": 2}
        overall = sorted(reputations, key=order.get)[0]
    elif local.get("risk_score", 0) >= 50:
        overall = "suspicious (local)"

    # persist the investigation record
    existing = db.execute(select(ThreatIndicator)
        .where(ThreatIndicator.indicator == value)).scalar_one_or_none()
    if existing:
        existing.last_seen = datetime.utcnow()
        existing.context = {"latest_lookup": {
            "virustotal": vt, "abuseipdb": abuse, "local": local}}
        indicator = existing
    else:
        indicator = ThreatIndicator(
            indicator=value, indicator_type=itype,
            reputation=overall or "unknown",
            risk_score=float(local.get("risk_score", 0)),
            source="provider+local" if reputations else "local-analysis",
            context={"latest_lookup": {"virustotal": vt, "abuseipdb": abuse, "local": local}},
        )
        db.add(indicator)
    db.flush()

    if body.note:
        db.add(IntelInvestigation(
            indicator_id=indicator.id, analyst_id=user.id, analyst_name=user.name,
            verdict="unknown", confidence="low", notes=body.note,
        ))

    audit.record(db, "indicator_lookup", user=user, resource=value,
                 details={"type": itype, "virustotal": vt.get("status"),
                          "abuseipdb": abuse.get("status")})
    db.commit()
    db.refresh(indicator)
    return {
        "indicator": IndicatorOut.model_validate(indicator).model_dump(),
        "virustotal": vt,
        "abuseipdb": abuse,
        "local_risk": local,
        "overall_reputation": overall,
        "sources_note": "Provider data is verbatim third-party intelligence. "
                        "local_risk is a locally generated heuristic from SentinelX event data.",
    }


@router.get("/indicators")
def list_indicators(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                     q: str = "", indicator_type: Optional[str] = None,
                     reputation: Optional[str] = None,
                     page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100)):
    stmt = select(ThreatIndicator)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(ThreatIndicator.indicator.ilike(like))
    if indicator_type:
        stmt = stmt.where(ThreatIndicator.indicator_type == indicator_type)
    if reputation:
        stmt = stmt.where(ThreatIndicator.reputation.ilike(f"%{reputation}%"))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    items = (db.execute(stmt.order_by(ThreatIndicator.last_seen.desc())
             .offset((page - 1) * page_size).limit(page_size)).scalars().all())
    return {"items": [IndicatorOut.model_validate(i).model_dump() for i in items],
            "total": total, "page": page, "page_size": page_size}


@router.get("/indicators/{indicator_id}")
def get_indicator(indicator_id: int, user: CurrentUser,
                  db: Annotated[Session, Depends(get_db)]):
    ind = db.get(ThreatIndicator, indicator_id)
    if ind is None:
        raise HTTPException(404, "Indicator not found")
    investigations = db.execute(select(IntelInvestigation)
        .where(IntelInvestigation.indicator_id == ind.id)
        .order_by(IntelInvestigation.created_at.desc())).scalars().all()
    return {
        "indicator": IndicatorOut.model_validate(ind).model_dump(),
        "investigations": [{
            "id": i.id, "analyst": i.analyst_name, "verdict": i.verdict,
            "confidence": i.confidence, "notes": i.notes, "created_at": i.created_at}
            for i in investigations],
    }


@router.post("/indicators/{indicator_id}/investigation", status_code=201)
def add_investigation(indicator_id: int, body: InvestigationCreate,
                       user: Annotated[User, RequireAnalyst],
                       db: Annotated[Session, Depends(get_db)]):
    ind = db.get(ThreatIndicator, indicator_id)
    if ind is None:
        raise HTTPException(404, "Indicator not found")
    inv = IntelInvestigation(
        indicator_id=ind.id, analyst_id=user.id, analyst_name=user.name,
        verdict=body.verdict, confidence=body.confidence, notes=body.notes,
    )
    db.add(inv)
    # analyst verdict updates the stored indicator view
    ind.reputation = body.verdict
    ind.source = "analyst"
    audit.record(db, "intel_investigation_recorded", user=user, resource=ind.indicator,
                 details={"verdict": body.verdict, "confidence": body.confidence})
    db.commit()
    db.refresh(inv)
    return {"id": inv.id, "verdict": inv.verdict, "confidence": inv.confidence,
            "notes": inv.notes, "analyst": inv.analyst_name, "created_at": inv.created_at}
