"""Log monitoring API: event list/search/filter/sort, ingestion, investigation."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import CurrentUser, RequireAnalyst, RequireViewer
from ..database import get_db
from ..models import SecurityEvent, User
from ..schemas import EventFilter, LogIngestRequest, MarkEventRequest, SecurityEventOut
from ..services import logparser

router = APIRouter(prefix="/api/events", tags=["log-monitoring"])


def _apply_filters(stmt, f: EventFilter):
    if f.q:
        like = f"%{f.q}%"
        stmt = stmt.where(or_(
            SecurityEvent.description.ilike(like),
            SecurityEvent.source.ilike(like),
            SecurityEvent.event_type.ilike(like),
            SecurityEvent.source_ip.ilike(like),
        ))
    if f.severity:
        stmt = stmt.where(SecurityEvent.severity == f.severity)
    if f.category:
        stmt = stmt.where(SecurityEvent.category == f.category)
    if f.event_type:
        stmt = stmt.where(SecurityEvent.event_type == f.event_type)
    if f.source:
        stmt = stmt.where(SecurityEvent.source == f.source)
    if f.start:
        stmt = stmt.where(SecurityEvent.timestamp >= f.start)
    if f.end:
        stmt = stmt.where(SecurityEvent.timestamp <= f.end)
    return stmt


@router.get("")
def list_events(
    user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
    q: str = "",
    severity: Optional[str] = Query(None, pattern="^(critical|high|medium|low|info)$"),
    category: Optional[str] = None,
    event_type: Optional[str] = None,
    source: Optional[str] = None,
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=500),
    order_by: str = Query("timestamp", pattern="^(timestamp|severity|source|event_type)$"),
    order_dir: str = Query("desc", pattern="^(asc|desc)$"),
):
    f = EventFilter(q=q, severity=severity, category=category, event_type=event_type,
                    source=source, start=start, end=end, page=page, page_size=page_size,
                    order_by=order_by, order_dir=order_dir)
    base = _apply_filters(select(SecurityEvent), f)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()

    col = getattr(SecurityEvent, f.order_by)
    order = col.desc() if f.order_dir == "desc" else col.asc()
    items = db.execute(base.order_by(order).offset((f.page - 1) * f.page_size).limit(f.page_size)).scalars().all()

    pages = (total + f.page_size - 1) // f.page_size
    return {
        "items": [SecurityEventOut.model_validate(e).model_dump() for e in items],
        "total": total, "page": f.page, "page_size": f.page_size, "pages": pages,
    }


@router.get("/facets")
def facets(user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    """Distinct values for filter dropdowns."""
    severities = [s for (s,) in db.execute(select(SecurityEvent.severity).distinct())]
    categories = [c for (c,) in db.execute(select(SecurityEvent.category).distinct())]
    sources = [s for (s,) in db.execute(select(SecurityEvent.source).distinct())]
    types = [t for (t,) in db.execute(select(SecurityEvent.event_type).distinct())]
    return {"severities": sorted(severities), "categories": sorted(categories),
            "sources": sorted(sources), "event_types": sorted(types)}


@router.post("/ingest", status_code=201)
def ingest(body: LogIngestRequest,
           user: Annotated[User, RequireAnalyst],
           db: Annotated[Session, Depends(get_db)]):
    """Ingest + normalize a batch of raw log lines into security events."""
    parsed = logparser.normalize(body.content, body.log_type)
    events = [logparser.to_model(p, body.source) for p in parsed]
    db.add_all(events)
    audit.record(db, "log_ingested", user=user, resource=body.source,
                 details={"lines": len(events), "log_type": body.log_type})
    db.commit()
    return {
        "ingested": len(events),
        "source": body.source,
        "log_type": body.log_type,
        "by_severity": {s: sum(1 for e in events if e.severity == s)
                        for s in ("critical", "high", "medium", "low", "info")},
    }


@router.patch("/{event_id}/investigation")
def mark_investigation(event_id: int, body: MarkEventRequest,
                       user: Annotated[User, RequireAnalyst],
                       db: Annotated[Session, Depends(get_db)]):
    ev = db.get(SecurityEvent, event_id)
    if ev is None:
        raise HTTPException(404, "Event not found")
    previous = ev.investigation
    ev.investigation = body.investigation
    audit.record(db, "event_investigation_marked", user=user, resource=f"event:{event_id}",
                 details={"from": previous, "to": body.investigation})
    db.commit()
    return {"id": ev.id, "investigation": ev.investigation}
