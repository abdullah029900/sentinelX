"""SentinelX FastAPI application factory.

Startup responsibilities:
  - create tables / run migrations
  - seed the initial administrator (if absent)
  - register automation workflow catalog rows
  - mount all routers
  - serve the built SPA (frontend/dist) in production
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import audit
from .config import get_settings
from .database import Base, SessionLocal, engine
from .models import User
from .routers import (
    admin_router, auth_router, automation, dashboard, detection, events, fim,
    incidents, redteam, reports, threatintel,
)
from .services import automations
from .auth import hash_password


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=f"{settings.app_name} API",
        version="1.0.0",
        description="Unified Cybersecurity Intelligence & Operations Platform — "
                    "SOC monitoring, authorized security assessment, automation, "
                    "threat intelligence and reporting.",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    _include_routers(app)
    _register_startup(app)

    # SPA serving (production build)
    dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
    if dist.exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def spa(full_path: str):
            file = dist / full_path
            if file.is_file():
                return FileResponse(file)
            return FileResponse(dist / "index.html")

    return app


def _include_routers(app: FastAPI) -> None:
    app.include_router(auth_router.router)
    app.include_router(dashboard.router)
    app.include_router(events.router)
    app.include_router(detection.router)
    app.include_router(fim.router)
    app.include_router(incidents.router)
    app.include_router(redteam.router)
    app.include_router(threatintel.router)
    app.include_router(automation.router)
    app.include_router(reports.router)
    app.include_router(admin_router.router)

    @app.get("/api/health", tags=["health"], include_in_schema=False)
    def health():
        return {"status": "ok", "app": get_settings().app_name}


def _register_startup(app: FastAPI) -> None:
    @app.on_event("startup")
    async def startup() -> None:
        Base.metadata.create_all(bind=engine)
        with SessionLocal() as db:
            _seed_admin(db)
            automations.seed_tasks(db)
            audit.record(db, "platform_started", resource=get_settings().environment)
            db.commit()
        from .services.scheduler import start_scheduler
        start_scheduler(app)

    @app.on_event("shutdown")
    async def shutdown() -> None:
        from .services.scheduler import stop_scheduler
        await stop_scheduler(app)


def _seed_admin(db) -> None:
    from sqlalchemy import select
    settings = get_settings()
    existing = db.execute(select(User).where(User.email == settings.admin_email.lower())).scalar_one_or_none()
    if existing is None:
        admin = User(
            name=settings.admin_name,
            email=settings.admin_email.lower(),
            password_hash=hash_password(settings.admin_password),
            role="administrator",
        )
        db.add(admin)
        db.flush()
        audit.record(db, "admin_seeded", resource=admin.email, severity="info",
                     details={"role": "administrator"})


# ---------------------------------------------------------------- misc

def create_app_with_error_handling() -> FastAPI:
    """App variant with global exception reporting (used by some deployments)."""
    app = create_app()

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    return app


app = create_app()
