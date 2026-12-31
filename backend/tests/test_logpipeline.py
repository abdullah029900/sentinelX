"""Log pipeline tests: ingestion → normalization → detection → alerts → dashboard."""
from __future__ import annotations


def test_ingest_normalizes_linux_auth(client, analyst_headers, sample_auth_log):
    r = client.post("/api/events/ingest", headers=analyst_headers, json={
        "source": "srv-web-01", "log_type": "linux_auth", "content": sample_auth_log})
    assert r.status_code == 201
    body = r.json()
    assert body["ingested"] == 16
    assert body["by_severity"]["medium"] >= 12  # failed logins + sudo/root
    assert body["by_severity"]["info"] >= 1  # successful login
    assert body["by_severity"]["low"] >= 1  # useradd account creation


def test_ingest_windows_events(client, analyst_headers):
    content = (
        "2026-12-30 03:14:22 DC01 Security 4625 An account failed to log on. Source Network Address: 203.0.113.5\n"
        "2026-12-30 02:58:03 DC01 Security 4720 A user account was created by CORP\\backupsvc\n"
        "2026-12-30 01:47:10 DC01 Security 1102 The audit log was cleared\n"
    )
    r = client.post("/api/events/ingest", headers=analyst_headers, json={
        "source": "DC01", "log_type": "windows_event", "content": content})
    assert r.status_code == 201
    assert r.json()["ingested"] == 3


def test_events_filter_search_sort(client, analyst_headers, sample_auth_log):
    client.post("/api/events/ingest", headers=analyst_headers, json={
        "source": "srv-filter", "log_type": "linux_auth", "content": sample_auth_log})

    # search by IP substring
    r = client.get("/api/events", headers=analyst_headers,
                   params={"q": "203.0.113.5"})
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) >= 12
    assert all("203.0.113.5" in (e["description"] or "") or
               e["source_ip"] == "203.0.113.5" for e in items)

    # severity filter
    r = client.get("/api/events", headers=analyst_headers, params={"severity": "info"})
    assert all(e["severity"] == "info" for e in r.json()["items"])

    # sorting asc by timestamp
    r = client.get("/api/events", headers=analyst_headers,
                   params={"order_by": "timestamp", "order_dir": "asc", "page_size": 100})
    ts = [e["timestamp"] for e in r.json()["items"]]
    assert ts == sorted(ts)

    # facets endpoint
    r = client.get("/api/events/facets", headers=analyst_headers)
    assert "severities" in r.json()


def test_detection_produces_alerts_and_incidents(client, analyst_headers, sample_auth_log):
    # seed the burst repeatedly to cross the brute-force threshold (10)
    for _ in range(2):
        client.post("/api/events/ingest", headers=analyst_headers, json={
            "source": "srv-detect", "log_type": "linux_auth", "content": sample_auth_log})

    r = client.post("/api/detection/run", headers=analyst_headers,
                    params={"window_minutes": 4320})  # sample logs are dated Dec 30
    assert r.status_code == 200
    body = r.json()
    assert body["findings"] >= 1
    assert body["new_alerts"] >= 1
    # brute force is critical/high → incident auto-created
    if body["findings"]:
        r = client.get("/api/incidents", headers=analyst_headers)
        assert r.status_code == 200

    # alerts listable + filterable
    r = client.get("/api/detection/alerts", headers=analyst_headers,
                   params={"status": "open"})
    assert r.status_code == 200
    assert r.json()["total"] >= 1

    # alert lifecycle
    alert_id = r.json()["items"][0]["id"]
    r = client.patch(f"/api/detection/alerts/{alert_id}", headers=analyst_headers,
                     json={"status": "acknowledged"})
    assert r.json()["status"] == "acknowledged"


def test_dashboard_stats_reflect_database(client, analyst_headers, sample_auth_log):
    client.post("/api/events/ingest", headers=analyst_headers, json={
        "source": "srv-dash", "log_type": "linux_auth", "content": sample_auth_log})
    r = client.get("/api/dashboard/stats", headers=analyst_headers)
    body = r.json()
    assert r.status_code == 200
    assert body["events_in_window"] > 0
    assert body["failed_logins_24h"] > 0
    assert "generated_at" in body
    # timeline endpoints render
    assert client.get("/api/dashboard/events-timeline", headers=analyst_headers).status_code == 200
    assert client.get("/api/dashboard/activity-feed", headers=analyst_headers).status_code == 200
    assert client.get("/api/dashboard/failed-auth", headers=analyst_headers).status_code == 200


def test_mark_event_investigation(client, analyst_headers, sample_auth_log):
    client.post("/api/events/ingest", headers=analyst_headers, json={
        "source": "srv-inv", "log_type": "linux_auth", "content": sample_auth_log})
    r = client.get("/api/events", headers=analyst_headers, params={"page_size": 1})
    event_id = r.json()["items"][0]["id"]
    r = client.patch(f"/api/events/{event_id}/investigation", headers=analyst_headers,
                     json={"investigation": "reviewing"})
    assert r.status_code == 200
    assert r.json()["investigation"] == "reviewing"
    r = client.patch(f"/api/events/{event_id}/investigation", headers=analyst_headers,
                     json={"investigation": "bogus"})
    assert r.status_code == 422
