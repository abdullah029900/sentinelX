#!/usr/bin/env python3
"""Lightweight forward-migration runner.

Applies versioned SQL scripts from backend/migrations/sql/NNN_*.sql in order,
tracking applied versions in the `schema_migrations` table. SQLAlchemy
`create_all` handles fresh databases; this runner covers incremental changes
on existing deployments (both SQLite dev and future PostgreSQL).
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from sqlalchemy import create_engine, text

from app.config import get_settings

MIGRATIONS_DIR = Path(__file__).parent / "sql"


def ensure_table(conn) -> None:
    conn.execute(text(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "version VARCHAR(32) PRIMARY KEY, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
    ))
    conn.commit()


def applied_versions(conn) -> set[str]:
    rows = conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
    return {r[0] for r in rows}


def run() -> int:
    settings = get_settings()
    engine = create_engine(
        settings.database_url,
        connect_args={"check_same_thread": False} if settings.database_url.startswith("sqlite") else {},
    )
    scripts = sorted(MIGRATIONS_DIR.glob("*.sql")) if MIGRATIONS_DIR.exists() else []
    if not scripts:
        print("[migrate] no migration scripts found — nothing to apply")
        return 0

    with engine.begin() as conn:
        ensure_table(conn)
        applied = applied_versions(conn)
        for script in scripts:
            version = script.stem
            if version in applied:
                continue
            sql = script.read_text()
            for statement in [s.strip() for s in sql.split(";") if s.strip()]:
                conn.execute(text(statement))
            conn.execute(text("INSERT INTO schema_migrations (version) VALUES (:v)"),
                         {"v": version})
            conn.commit()
            print(f"[migrate] applied {version} ({script.name})")
    print("[migrate] schema up to date")
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    sys.exit(run())
