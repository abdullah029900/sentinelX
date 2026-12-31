"""File Integrity Monitoring (FIM) service.

Baseline / verify workflow over configured directories:
  - baseline: hash every file (SHA-256) and store as change_type='baseline'
  - verify:   re-hash and record created / modified / deleted / restored changes

Every change is also written as a SecurityEvent so it flows into the SOC feed.
"""
from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..models import FileIntegrityRecord, SecurityEvent

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".cache"}
SKIP_EXT = {".pyc", ".pyo", ".log", ".tmp", ".swp", ".pid", ".lock"}


def _hash_file(path: str) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def iter_files(root: str) -> Iterable[str]:
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if os.path.splitext(name)[1].lower() in SKIP_EXT:
                continue
            yield os.path.join(dirpath, name)


def resolve_watch_dirs(directories: list[str]) -> list[str]:
    """Validate/normalize watched directories; keep only existing local paths."""
    valid: list[str] = []
    for d in directories:
        d = d.strip()
        if d and os.path.exists(d):
            valid.append(os.path.abspath(d))
    return valid


def baseline(db: Session, directories: list[str]) -> dict:
    """Create a fresh baseline for each directory."""
    created = 0
    for d in directories:
        # a new baseline supersedes prior baseline rows for this directory
        db.execute(delete(FileIntegrityRecord).where(
            FileIntegrityRecord.directory == d,
            FileIntegrityRecord.change_type == "baseline",
        ))
        for fpath in iter_files(d):
            digest = _hash_file(fpath)
            if digest is None:
                continue
            db.add(FileIntegrityRecord(
                file_path=fpath,
                sha256_hash=digest,
                size_bytes=os.path.getsize(fpath) if os.path.exists(fpath) else 0,
                change_type="baseline",
                directory=d,
            ))
            created += 1
    db.flush()
    return {"directory_count": len(directories), "baseline_files": created}


def _latest_per_path(db: Session, directory: str) -> dict[str, FileIntegrityRecord]:
    """Latest integrity record per file path within a directory."""
    rows = db.execute(
        select(FileIntegrityRecord)
        .where(FileIntegrityRecord.directory == directory)
        .order_by(FileIntegrityRecord.file_path, FileIntegrityRecord.timestamp)
    ).scalars().all()
    latest: dict[str, FileIntegrityRecord] = {}
    for r in rows:
        latest[r.file_path] = r
    return latest


def verify(db: Session, directories: list[str]) -> dict:
    """Compare current filesystem against the newest records; record changes."""
    summary = {"modified": 0, "created": 0, "deleted": 0, "restored": 0, "unchanged": 0, "changes": []}

    for d in directories:
        if not os.path.exists(d):
            continue
        latest = _latest_per_path(db, d)
        current: dict[str, str | None] = {}
        for fpath in iter_files(d):
            current[fpath] = _hash_file(fpath)

        for fpath, digest in current.items():
            prev = latest.get(fpath)
            if prev is None:
                rec = FileIntegrityRecord(
                    file_path=fpath, sha256_hash=digest or "",
                    size_bytes=os.path.getsize(fpath), change_type="created",
                    directory=d, prev_hash=None)
                db.add(rec)
                summary["created"] += 1
                summary["changes"].append({"path": fpath, "type": "created"})
            elif prev.sha256_hash != digest:
                rec = FileIntegrityRecord(
                    file_path=fpath, sha256_hash=digest or "",
                    size_bytes=os.path.getsize(fpath), change_type="modified",
                    directory=d, prev_hash=prev.sha256_hash)
                db.add(rec)
                summary["modified"] += 1
                summary["changes"].append({"path": fpath, "type": "modified",
                                           "prev": prev.sha256_hash[:16], "new": (digest or "")[:16]})
            else:
                # baseline deleted then restored? if latest record was 'deleted', mark restored
                if prev.change_type == "deleted":
                    rec = FileIntegrityRecord(
                        file_path=fpath, sha256_hash=digest or "",
                        size_bytes=os.path.getsize(fpath), change_type="restored",
                        directory=d, prev_hash=prev.sha256_hash)
                    db.add(rec)
                    summary["restored"] += 1
                    summary["changes"].append({"path": fpath, "type": "restored"})
                else:
                    summary["unchanged"] += 1

        for fpath, prev in latest.items():
            if fpath not in current and prev.change_type != "deleted":
                rec = FileIntegrityRecord(
                    file_path=fpath, sha256_hash="", size_bytes=0, change_type="deleted",
                    directory=d, prev_hash=prev.sha256_hash)
                db.add(rec)
                summary["deleted"] += 1
                summary["changes"].append({"path": fpath, "type": "deleted"})

    # FIM changes flow into the SOC event stream as well
    for change in summary["changes"]:
        ct = change["type"]
        severity = "high" if ct == "modified" else ("medium" if ct == "created" else "medium" if ct == "restored" else "medium")
        if ct == "created":
            severity = "medium"
        elif ct == "deleted":
            severity = "high"
        elif ct == "modified":
            severity = "high"
        db.add(SecurityEvent(
            source="fim-sensor",
            event_type=f"file_{ct}",
            category="file_integrity",
            severity=severity,
            description=f"File {ct}: {change['path']}",
        ))
    db.flush()
    return summary


def stats(db: Session) -> dict:
    total = db.execute(select(func.count()).select_from(FileIntegrityRecord)).scalar_one()
    latest_changes = db.execute(
        select(FileIntegrityRecord).where(FileIntegrityRecord.change_type != "baseline")
        .order_by(FileIntegrityRecord.timestamp.desc()).limit(10)
    ).scalars().all()
    by_type = dict(db.execute(
        select(FileIntegrityRecord.change_type, func.count())
        .group_by(FileIntegrityRecord.change_type)
    ).all())
    return {
        "total_records": total,
        "by_change_type": {k: v for k, v in by_type.items()},
        "recent": [
            {"file_path": r.file_path, "change_type": r.change_type,
             "sha256_hash": r.sha256_hash, "timestamp": r.timestamp}
            for r in latest_changes
        ],
    }
