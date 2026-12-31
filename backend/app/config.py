"""SentinelX application configuration.

All runtime settings are sourced from environment variables (12-factor style),
with safe development defaults. Secrets must be provided via .env — never committed.
"""
from __future__ import annotations

import os
from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Application
    app_name: str = "SentinelX"
    environment: str = "development"
    secret_key: str = "dev-insecure-secret-change-me"
    access_token_expire_minutes: int = 60
    refresh_token_expire_days: int = 7

    # Database — SQLite for dev; PostgreSQL-compatible SQLAlchemy architecture.
    database_url: str = "sqlite:///./sentinelx.db"

    # Initial administrator (seeded once on first startup)
    admin_name: str = "SOC Administrator"
    admin_email: str = "admin@sentinelx.io"
    admin_password: str = "ChangeMeImmediately!"

    # Threat intelligence integrations (empty => integration reports "not configured")
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""

    # Red team safeguard: only these targets may be assessed.
    authorized_targets: str = "127.0.0.1,localhost"

    # Detection thresholds
    brute_force_threshold: int = 10
    brute_force_window_minutes: int = 10
    failed_login_alert_threshold: int = 5
    off_hours_start: int = 0
    off_hours_end: int = 6

    # File integrity monitoring: directories under baseline watch
    fim_directories: str = ""

    # Background scheduler (periodic detection & FIM sweeps; DB-overridable)
    scheduler_enabled: bool = True
    detection_interval_minutes: int = 15
    fim_verify_interval_minutes: int = 60

    # Server
    host: str = "0.0.0.0"
    port: int = 8000

    @field_validator("database_url")
    @classmethod
    def _valid_db_url(cls, v: str) -> str:
        # only accept URLs we can actually use (external env may inject others)
        if not (v.startswith("sqlite") or v.startswith("postgresql")):
            return "sqlite:///./sentinelx.db"
        return v

    @property
    def authorized_target_list(self) -> list[str]:
        return [t.strip() for t in self.authorized_targets.split(",") if t.strip()]

    @property
    def fim_directory_list(self) -> list[str]:
        return [t.strip() for t in self.fim_directories.split(";") if t.strip()]

    def is_authorized_target(self, target: str) -> bool:
        """Exact-match (case-insensitive) authorization check for assessment targets."""
        target = target.strip().lower()
        return any(target == t.lower() for t in self.authorized_target_list)


@lru_cache
def get_settings() -> Settings:
    return Settings()
