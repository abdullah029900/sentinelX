"""Audit logging helper — every security-relevant action is recorded."""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from .models import AuditLog, User


def record(
    db: Session,
    action: str,
    user: User | None = None,
    resource: str = "",
    severity: str = "info",
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditLog:
    log = AuditLog(
        user_id=user.id if user else None,
        user_email=user.email if user else "anonymous",
        action=action,
        resource=resource,
        severity=severity,
        details=details,
    )
    db.add(log)
    if commit:
        db.commit()
    return log
