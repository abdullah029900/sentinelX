"""Shared fixtures: isolated test app + DB + authenticated clients per role."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

os.environ.setdefault("SECRET_KEY", "test-secret-key-for-ci-only")
os.environ["DATABASE_URL"] = "sqlite:///./test_sentinelx.db"

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture(scope="session")
def app():
    _app = create_app()
    Base.metadata.create_all(bind=engine)
    yield _app
    engine.dispose()
    db_path = Path("test_sentinelx.db")
    if db_path.exists():
        db_path.unlink()


@pytest.fixture()
def client(app):
    # context manager triggers startup hooks (DB create_all + admin seeding)
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def admin_headers(client):
    from app.config import get_settings
    s = get_settings()
    r = client.post("/api/auth/login", json={
        "email": s.admin_email, "password": s.admin_password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_user(client, admin_headers, name, email, role, password="Passw0rd!123"):
    r = client.post("/api/auth/register", json={
        "name": name, "email": email, "password": password, "confirm_password": password})
    if r.status_code == 409:
        # already exists from a previous test (session DB) — just log in
        r = client.post("/api/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200
        return {"Authorization": f"Bearer {r.json()['access_token']}"}, r.json()["user"]["id"]
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    r = client.patch(f"/api/auth/users/{uid}/role", headers=admin_headers,
                     json={"role": role})
    assert r.status_code == 200, r.text
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}, uid


@pytest.fixture()
def analyst_headers(client, admin_headers):
    h, _ = _make_user(client, admin_headers, "SOC Analyst",
                       "analyst@sentinelx.io", "soc_analyst")
    return h


@pytest.fixture()
def engineer_headers(client, admin_headers):
    h, _ = _make_user(client, admin_headers, "Security Engineer",
                       "engineer@sentinelx.io", "security_engineer")
    return h


@pytest.fixture()
def viewer_headers(client, admin_headers):
    h, _ = _make_user(client, admin_headers, "Viewer", "viewer@sentinelx.io", "viewer")
    return h


@pytest.fixture()
def sample_auth_log() -> str:
    """A realistic Linux auth.log excerpt including a small brute-force burst."""
    lines = []
    for i in range(12):
        lines.append(
            f"Dec 30 0{i % 10}:1{i % 6}:22 srv-web-01 sshd[243{i}]: "
            f"Failed password for invalid user admin from 203.0.113.5 port 41{220 + i} ssh2"
        )
    lines += [
        "Dec 30 09:14:22 srv-web-01 sshd[2500]: Accepted password for jsmith from 10.10.3.44 port 51234 ssh2",
        "Dec 30 09:15:01 srv-web-01 sudo: jsmith : COMMAND=/usr/bin/apt update",
        "Dec 30 09:16:44 srv-web-01 useradd[2214]: new user: name=svc-backup",
        "Dec 30 09:17:02 srv-web-01 su[2231]: session opened for user root by jsmith(uid=1000)",
    ]
    return "\n".join(lines)
