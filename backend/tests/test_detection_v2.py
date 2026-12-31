"""v2 detection rules (R9-R12) and background scheduler tests."""
from __future__ import annotations

import json


def _ingest(client, headers, source, content, log_type="linux_auth"):
    r = client.post("/api/events/ingest", headers=headers,
                    json={"source": source, "log_type": log_type, "content": content})
    assert r.status_code == 201, r.text


def _run(client, headers, window=10080):
    r = client.post("/api/detection/run", headers=headers, params={"window_minutes": window})
    assert r.status_code == 200, r.text
    return r.json()


def _rule_ids(client, headers):
    r = client.get("/api/detection/alerts", headers=headers, params={"page_size": 200})
    assert r.status_code == 200
    return {a["rule_id"] for a in r.json()["items"]}


def test_brute_force_success_rule(client, analyst_headers):
    """R9: many failures followed by a SUCCESS from the same IP → critical."""
    lines = [
        f"Dec 30 10:{i:02d}:22 srv-x sshd[2{i}00]: Failed password for invalid user admin "
        f"from 185.99.9.9 port 400{i} ssh2"
        for i in range(10)
    ]
    lines.append("Dec 30 10:45:00 srv-x sshd[2999]: Accepted password for admin from 185.99.9.9 port 4444 ssh2")
    _ingest(client, analyst_headers, "srv-x", "\n".join(lines))

    result = _run(client, analyst_headers)
    assert result["findings"] >= 1
    assert "brute_force_success" in _rule_ids(client, analyst_headers)


def test_lateral_movement_rule(client, analyst_headers):
    """R10: one source IP failing auth across ≥3 distinct hosts."""
    for i, src in enumerate(["host-a", "host-b", "host-c"]):
        _ingest(client, analyst_headers, src,
                f"Dec 30 11:0{i}:10 {src} sshd[31{i}]: Failed password for root "
                f"from 190.77.6.6 port 551{i} ssh2")
    _run(client, analyst_headers)
    assert "lateral_movement" in _rule_ids(client, analyst_headers)


def test_beaconing_pattern_rule(client, analyst_headers):
    """R11: 10 events at exact 60s intervals from one IP → low-jitter beaconing."""
    events = [
        {"event_type": "auth_success", "severity": "info",
         "description": "health-check session", "source_ip": "10.55.5.5",
         "timestamp": f"2026-12-30T12:{i:02d}:00"}
        for i in range(10)
    ]
    _ingest(client, analyst_headers, "beacon-test",
            "\n".join(json.dumps(e) for e in events), log_type="json")
    _run(client, analyst_headers)
    assert "beaconing_pattern" in _rule_ids(client, analyst_headers)


def test_audit_log_cleared_rule(client, analyst_headers):
    """R12: Windows 1102 (audit log cleared) → critical defense-evasion alert."""
    _ingest(client, analyst_headers, "DC02",
            "2026-12-30 01:47:10 DC02 Security 1102 The audit log was cleared. Subject: CORP\\backupsvc",
            log_type="windows_event")
    _run(client, analyst_headers)
    assert "audit_log_cleared" in _rule_ids(client, analyst_headers)


def test_scheduler_detection_tick_is_audited(client, admin_headers, analyst_headers):
    """run_detection_tick persists through the same code path as manual runs."""
    _ingest(client, analyst_headers, "sched-src",
            "Dec 30 12:00:00 sched-src sshd[1]: Failed password for invalid user test "
            "from 203.0.113.5 port 40000 ssh2")

    from app.services.scheduler import run_detection_tick
    result = run_detection_tick()
    assert "findings" in result and "new_alerts" in result

    r = client.get("/api/admin/audit-logs", headers=admin_headers,
                   params={"action": "detection_run", "page_size": 10})
    assert r.status_code == 200
    entries = r.json()["items"]
    assert any((e.get("details") or {}).get("triggered_by") == "scheduler" for e in entries)


def test_scheduler_fim_tick_skips_unconfigured(client, admin_headers):
    """FIM tick is a safe no-op when no directories are configured."""
    from app.services.scheduler import run_fim_tick
    result = run_fim_tick()
    assert "skipped" in result


def test_scheduler_config_roundtrip(client, admin_headers):
    """Admin settings toggle + intervals persist and are readable."""
    r = client.put("/api/admin/settings", headers=admin_headers, json={
        "scheduler_enabled": False, "detection_interval_minutes": 5,
        "fim_verify_interval_minutes": 30,
    })
    assert r.status_code == 200
    assert "scheduler_enabled" in r.json()["changed"]

    r = client.get("/api/admin/settings", headers=admin_headers)
    sched = r.json()["scheduler"]
    assert sched["enabled"] is False
    assert sched["detection_interval_minutes"] == 5
    assert sched["fim_verify_interval_minutes"] == 30

    # restore default for other tests
    client.put("/api/admin/settings", headers=admin_headers,
               json={"scheduler_enabled": True})


def test_non_admin_cannot_toggle_scheduler(client, analyst_headers):
    r = client.put("/api/admin/settings", headers=analyst_headers,
                   json={"scheduler_enabled": False})
    assert r.status_code == 403
