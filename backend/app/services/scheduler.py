"""Background security scheduler.

Runs periodic security sweeps inside the API process:
  - detection engine sweep every `detection_interval_minutes` (default 15)
  - FIM verification every `fim_verify_interval_minutes` (default 60) when
    directories are configured

Every ~30s the loop re-reads its configuration from app_settings, so
administrators can enable/disable it and change intervals at runtime
(Settings UI → Background Security Scheduler) with no restart.

Scheduled runs go through the SAME validated code paths as manual runs
(detection_engine.persist_findings / fim_service.verify): alerts and
incidents are deduped against open alerts, and every tick is audited with
triggered_by='scheduler'.
"""
from __future__ import annotations

import asyncio
import logging
import time

from sqlalchemy.orm import Session

from .. import audit
from ..config import get_settings
from ..database import SessionLocal
from ..models import AppSetting
from . import detection_engine, fim_service

log = logging.getLogger("sentinelx.scheduler")

CHECK_INTERVAL_SECONDS = 30


def _override(db: Session, key: str, default):
    row = db.get(AppSetting, key)
    if row is None or row.value in (None, ""):
        return default
    return row.value


def _override_bool(db: Session, key: str, default: bool) -> bool:
    raw = _override(db, key, None)
    if raw is None:
        return default
    return str(raw).lower() in ("1", "true", "yes", "on")


def _override_int(db: Session, key: str, default: int) -> int:
    raw = _override(db, key, None)
    if raw is None:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def scheduler_config(db: Session) -> dict:
    """Effective scheduler config: DB app_settings override env defaults."""
    s = get_settings()
    return {
        "enabled": _override_bool(db, "scheduler_enabled", s.scheduler_enabled),
        "detection_interval_minutes": _override_int(db, "detection_interval_minutes",
                                                    s.detection_interval_minutes),
        "fim_verify_interval_minutes": _override_int(db, "fim_verify_interval_minutes",
                                                     s.fim_verify_interval_minutes),
    }


# --------------------------------------------------------------- tick actions

def run_detection_tick(window_minutes: int | None = None, db: Session | None = None) -> dict:
    """One scheduled detection sweep (alerts + incidents + audit entry)."""
    own = db is None
    db = db if db is not None else SessionLocal()
    try:
        s = get_settings()
        window = window_minutes or max(s.brute_force_window_minutes, 60)
        findings = detection_engine.run_all_rules(db, window_minutes=window)
        return detection_engine.persist_findings(db, window, findings,
                                                 triggered_by="scheduler")
    finally:
        if own:
            db.close()


def run_fim_tick(db: Session | None = None) -> dict:
    """One scheduled FIM verification pass (skips when unconfigured)."""
    own = db is None
    db = db if db is not None else SessionLocal()
    try:
        from .automations import get_fim_dirs
        dirs = get_fim_dirs(db)
        if not dirs:
            return {"skipped": "no FIM directories configured"}
        summary = fim_service.verify(db, dirs)
        summary.pop("changes", None)
        audit.record(db, "fim_scheduled_verify", resource="scheduler",
                     details={"modified": summary.get("modified", 0),
                              "created": summary.get("created", 0),
                              "deleted": summary.get("deleted", 0),
                              "restored": summary.get("restored", 0)},
                     commit=True)
        return summary
    finally:
        if own:
            db.close()


# --------------------------------------------------------------- main loop

async def scheduler_loop() -> None:
    # initialize "last run" to now so nothing fires immediately on boot;
    # the first detection sweep happens after detection_interval_minutes.
    state = {"last_detection": time.monotonic(), "last_fim": time.monotonic()}
    log.info("scheduler loop started")
    while True:
        try:
            with SessionLocal() as db:
                cfg = scheduler_config(db)
            now = time.monotonic()
            if cfg["enabled"]:
                det_int = max(1, cfg["detection_interval_minutes"]) * 60
                fim_int = max(1, cfg["fim_verify_interval_minutes"]) * 60
                if now - state["last_detection"] >= det_int:
                    state["last_detection"] = now
                    result = await asyncio.to_thread(run_detection_tick)
                    log.info("scheduled detection sweep: %s", result)
                if now - state["last_fim"] >= fim_int:
                    state["last_fim"] = now
                    result = await asyncio.to_thread(run_fim_tick)
                    log.info("scheduled FIM verify: %s", result)
        except asyncio.CancelledError:
            log.info("scheduler loop cancelled")
            break
        except Exception:  # noqa: BLE001 — the loop must never die
            log.exception("scheduler tick failed")
        await asyncio.sleep(CHECK_INTERVAL_SECONDS)


def start_scheduler(app) -> None:
    if getattr(app.state, "scheduler_task", None) is not None:
        return
    app.state.scheduler_task = asyncio.create_task(scheduler_loop())


async def stop_scheduler(app) -> None:
    task = getattr(app.state, "scheduler_task", None)
    if task is None:
        return
    task.cancel()
    app.state.scheduler_task = None
    try:
        await task
    except (asyncio.CancelledError, Exception):
        pass
