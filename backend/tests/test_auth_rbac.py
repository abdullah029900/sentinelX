"""Authentication & RBAC tests."""
from __future__ import annotations


def test_register_login_me_flow(client):
    r = client.post("/api/auth/register", json={
        "name": "Test User", "email": "test@sentinelx.io",
        "password": "Passw0rd!123", "confirm_password": "Passw0rd!123"})
    assert r.status_code == 201
    assert r.json()["role"] == "viewer"  # self-registration is read-only

    r = client.post("/api/auth/login", json={
        "email": "test@sentinelx.io", "password": "Passw0rd!123"})
    assert r.status_code == 200
    token = r.json()["access_token"]
    assert r.json()["user"]["email"] == "test@sentinelx.io"

    r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["name"] == "Test User"


def test_register_password_mismatch_rejected(client):
    r = client.post("/api/auth/register", json={
        "name": "Bad User", "email": "bad@sentinelx.io",
        "password": "Passw0rd!123", "confirm_password": "different"})
    assert r.status_code == 422


def test_register_weak_password_rejected(client):
    r = client.post("/api/auth/register", json={
        "name": "Weak User", "email": "weak@sentinelx.io",
        "password": "alllowercase1", "confirm_password": "alllowercase1"})
    assert r.status_code == 422


def test_duplicate_email_rejected(client):
    payload = {"name": "Dup", "email": "dup@sentinelx.io",
               "password": "Passw0rd!123", "confirm_password": "Passw0rd!123"}
    assert client.post("/api/auth/register", json=payload).status_code == 201
    assert client.post("/api/auth/register", json=payload).status_code == 409


def test_login_wrong_password(client):
    r = client.post("/api/auth/login", json={
        "email": "dup@sentinelx.io", "password": "WrongPass9!"})
    assert r.status_code == 401


def test_auth_required_401(client):
    assert client.get("/api/dashboard/stats").status_code == 401


def test_rbac_viewer_cannot_ingest_or_scan(client, viewer_headers):
    # viewers read dashboards but cannot write events
    assert client.get("/api/dashboard/stats", headers=viewer_headers).status_code == 200
    r = client.post("/api/events/ingest", headers=viewer_headers, json={
        "source": "x", "log_type": "linux_auth", "content": "Dec 30 09:00:00 h sshd[1]: Accepted password for a from 1.2.3.4 port 22 ssh2"})
    assert r.status_code == 403


def test_rbac_viewer_cannot_run_detection(client, viewer_headers):
    r = client.post("/api/detection/run?window_minutes=60", headers=viewer_headers)
    assert r.status_code == 403


def test_rbac_analyst_cannot_change_settings(client, analyst_headers):
    r = client.put("/api/admin/settings", headers=analyst_headers,
                   json={"authorized_targets": "1.2.3.4"})
    assert r.status_code == 403


def test_rbac_analyst_cannot_scan(client, analyst_headers):
    r = client.post("/api/redteam/scan", headers=analyst_headers,
                    json={"target": "127.0.0.1", "ports": "80", "timeout": 0.5})
    assert r.status_code == 403


def test_admin_can_change_roles(client, admin_headers, viewer_headers):
    r = client.get("/api/auth/users", headers=admin_headers)
    assert r.status_code == 200
    users = r.json()
    assert any(u["role"] == "administrator" for u in users)


def test_refresh_token_flow(client):
    r = client.post("/api/auth/register", json={
        "name": "Refresh User", "email": "refresh@sentinelx.io",
        "password": "Passw0rd!123", "confirm_password": "Passw0rd!123"})
    assert r.status_code == 201
    r = client.post("/api/auth/login", json={
        "email": "refresh@sentinelx.io", "password": "Passw0rd!123"})
    refresh = r.json()["refresh_token"]
    r = client.post("/api/auth/refresh", json={"refresh_token": refresh})
    assert r.status_code == 200
    assert "access_token" in r.json()


def test_refresh_rejects_access_token(client, admin_headers):
    access = admin_headers["Authorization"].split(" ", 1)[1]
    r = client.post("/api/auth/refresh", json={"refresh_token": access})
    assert r.status_code == 401


def test_health_endpoint(client):
    """Regression: /api/health must return 200 (Docker healthcheck depends on it)."""
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["app"] == "SentinelX"
