"""Incident management API: lifecycle, notes, evidence, assignment."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import CurrentUser, RequireAnalyst
from ..database import get_db
from ..models import Incident, IncidentEvidence, IncidentNote, User
from ..schemas import (
    EvidenceCreate, IncidentCreate, IncidentDetail, IncidentOut, IncidentUpdate,
    NoteCreate,
)

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


def _next_ref(db: Session) -> str:
    count = db.execute(select(func.count()).select_from(Incident)).scalar_one()
    # guard against reference collisions from deleted rows
    while True:
        ref = f"INC-{count + 1:04d}"
        if db.execute(select(Incident).where(Incident.incident_ref == ref)).scalar_one_or_none() is None:
            return ref
        count += 1


def _detail(inc: Incident, db: Session) -> dict:
    assignee = db.get(User, inc.assigned_to) if inc.assigned_to else None
    notes = db.execute(select(IncidentNote).where(IncidentNote.incident_id == inc.id)
                       .order_by(IncidentNote.created_at.desc())).scalars().all()
    evidence = db.execute(select(IncidentEvidence).where(IncidentEvidence.incident_id == inc.id)
                          .order_by(IncidentEvidence.created_at.desc())).scalars().all()
    base = IncidentDetail(**IncidentOut.model_validate(inc).model_dump()).model_dump()
    base["assignee_name"] = assignee.name if assignee else None
    base["notes"] = [{"id": n.id, "author": n.author_name, "content": n.content,
                      "created_at": n.created_at} for n in notes]
    base["evidence"] = [{"id": e.id, "kind": e.kind, "ref": e.ref,
                         "description": e.description, "payload": e.payload,
                         "created_at": e.created_at} for e in evidence]
    return base


@router.get("")
def list_incidents(user: CurrentUser, db: Annotated[Session, Depends(get_db)],
                   status_filter: Optional[str] = Query(None, alias="status",
                       pattern="^(new|investigating|contained|resolved|closed)$"),
                   severity: Optional[str] = Query(None, pattern="^(critical|high|medium|low|info)$"),
                   q: str = "", assigned: Optional[int] = None,
                   page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100)):
    stmt = select(Incident)
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if assigned:
        stmt = stmt.where(Incident.assigned_to == assigned)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Incident.title.ilike(like), Incident.description.ilike(like),
                              Incident.incident_ref.ilike(like)))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    items = (db.execute(stmt.order_by(Incident.updated_at.desc())
             .offset((page - 1) * page_size).limit(page_size)).scalars().all())
    return {"items": [_summary(i, db) for i in items], "total": total,
            "page": page, "page_size": page_size}


def _summary(inc: Incident, db: Session) -> dict:
    assignee = db.get(User, inc.assigned_to) if inc.assigned_to else None
    return {
        "id": inc.id, "incident_ref": inc.incident_ref, "title": inc.title,
        "severity": inc.severity, "status": inc.status, "source": inc.source,
        "detected_at": inc.detected_at, "assigned_to": inc.assigned_to,
        "assignee_name": assignee.name if assignee else None,
        "created_at": inc.created_at, "updated_at": inc.updated_at,
    }


@router.post("", status_code=201)
def create_incident(body: IncidentCreate, user: Annotated[User, RequireAnalyst],
                    db: Annotated[Session, Depends(get_db)]):
    inc = Incident(
        incident_ref=_next_ref(db), title=body.title, description=body.description,
        severity=body.severity, source=body.source, assigned_to=body.assigned_to,
        status="new",
    )
    db.add(inc)
    db.flush()
    audit.record(db, "incident_created", user=user, resource=inc.incident_ref,
                 severity=body.severity, details={"title": body.title})
    db.commit()
    db.refresh(inc)
    return _detail(inc, db)


@router.get("/{incident_id}")
def get_incident(incident_id: int, user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found")
    return _detail(inc, db)


@router.patch("/{incident_id}")
def update_incident(incident_id: int, body: IncidentUpdate,
                    user: Annotated[User, RequireAnalyst],
                    db: Annotated[Session, Depends(get_db)]):
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found")
    changes = {}
    for field in ("title", "description", "severity", "status", "assigned_to"):
        val = getattr(body, field)
        if val is not None:
            if getattr(inc, field) != val:
                changes[field] = {"from": getattr(inc, field), "to": val}
            setattr(inc, field, val)
    if changes:
        audit.record(db, "incident_updated", user=user, resource=inc.incident_ref,
                     severity=inc.severity, details=changes)
        db.commit()
    db.refresh(inc)
    return _detail(inc, db)


@router.post("/{incident_id}/notes", status_code=201)
def add_note(incident_id: int, body: NoteCreate, user: Annotated[User, RequireAnalyst],
             db: Annotated[Session, Depends(get_db)]):
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found")
    note = IncidentNote(incident_id=inc.id, author_id=user.id, author_name=user.name,
                        content=body.content)
    db.add(note)
    inc.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(note)
    audit.record(db, "incident_note_added", user=user, resource=inc.incident_ref)
    db.commit()
    return {"id": note.id, "author": note.author_name, "content": note.content,
            "created_at": note.created_at}


@router.post("/{incident_id}/evidence", status_code=201)
def add_evidence(incident_id: int, body: EvidenceCreate,
                 user: Annotated[User, RequireAnalyst],
                 db: Annotated[Session, Depends(get_db)]):
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found")
    ev = IncidentEvidence(incident_id=inc.id, kind=body.kind, ref=body.ref,
                          description=body.description, payload=body.payload)
    db.add(ev)
    audit.record(db, "incident_evidence_added", user=user, resource=inc.incident_ref,
                 details={"kind": body.kind})
    db.commit()
    db.refresh(ev)
    return {"id": ev.id, "kind": ev.kind, "ref": ev.ref,
            "description": ev.description, "created_at": ev.created_at}


@router.delete("/{incident_id}", status_code=204)
def delete_incident(incident_id: int, user: Annotated[User, RequireAnalyst],
                    db: Annotated[Session, Depends(get_db)]):
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found")
    audit.record(db, "incident_deleted", user=user, resource=inc.incident_ref, severity="high")
    db.delete(inc)
    db.commit()
