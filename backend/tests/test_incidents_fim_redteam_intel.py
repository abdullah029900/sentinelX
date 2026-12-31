"""Incident management, FIM, Red Team guards, intel & automation tests."""
from __future__ import annotations

from pathlib import Path


# ---------------------------------------------------------------- incidents

def test_incident_lifecycle(client, analyst_headers):
    r = client.post("/api/incidents", headers=analyst_headers, json={
        "title": "Suspicious logon pattern", "description": "Repeated failures then success",
        "severity": "high", "source": "manual"})
    assert r.status_code == 201
    inc = r.json()
    assert inc["status"] == "new"
    assert inc["incident_ref"].startswith("INC-")

    # update status + assignment
    r = client.patch(f"/api/incidents/{inc['id']}", headers=analyst_headers,
                     json={"status": "investigating", "assigned_to": None})
    assert r.json()["status"] == "investigating"

    # notes + evidence persist
    r = client.post(f"/api/incidents/{inc['id']}/notes", headers=analyst_headers,
                    json={"content": "Correlated with brute-force alert at 03:14 UTC"})
    assert r.status_code == 201
    r = client.post(f"/api/incidents/{inc['id']}/evidence", headers=analyst_headers,
                    json={"kind": "alert", "ref": "42",
                          "description": "brute_force rule fired",
                          "payload": {"ip": "203.0.113.5"}})
    assert r.status_code == 201

    r = client.get(f"/api/incidents/{inc['id']}", headers=analyst_headers)
    detail = r.json()
    assert detail["notes"][0]["content"].startswith("Correlated")
    assert detail["evidence"][0]["kind"] == "alert"

    # list filters
    r = client.get("/api/incidents", headers=analyst_headers,
                   params={"status": "investigating"})
    assert all(i["status"] == "investigating" for i in r.json()["items"])


# ---------------------------------------------------------------- FIM

def test_fim_baseline_and_detect_modification(client, engineer_headers, tmp_path):
    target = tmp_path / "fim-watch"
    target.mkdir()
    (target / "app.conf").write_text("version=1\n")

    r = client.put("/api/fim/config", headers=engineer_headers,
                   json={"directories": [str(target)]})
    assert r.status_code == 200

    r = client.post("/api/fim/baseline", headers=engineer_headers)
    assert r.status_code == 200
    assert r.json()["baseline_files"] >= 1

    # modify + create + delete
    (target / "app.conf").write_text("version=2\n")
    (target / "new-file.bin").write_bytes(b"\x00\x01")
    r = client.post("/api/fim/verify", headers=engineer_headers)
    body = r.json()
    assert body["modified"] == 1
    assert body["created"] == 1

    (target / "new-file.bin").unlink()
    r = client.post("/api/fim/verify", headers=engineer_headers)
    assert r.json()["deleted"] == 1

    # records + stats
    r = client.get("/api/fim/records", headers=engineer_headers,
                   params={"change_type": "modified"})
    assert r.json()["total"] >= 1
    assert client.get("/api/fim/stats", headers=engineer_headers).status_code == 200


# ---------------------------------------------------------------- red team guards

def test_scan_requires_authorization(client, engineer_headers):
    r = client.post("/api/redteam/scan", headers=engineer_headers,
                    json={"target": "203.0.113.99", "ports": "22", "timeout": 0.5})
    assert r.status_code == 403
    assert "authorized" in r.json()["detail"].lower()


def test_scan_requires_engineer_role(client, viewer_headers):
    r = client.post("/api/redteam/scan", headers=viewer_headers,
                    json={"target": "127.0.0.1", "ports": "22", "timeout": 0.5})
    assert r.status_code == 403


def test_scan_authorized_target_runs(client, engineer_headers):
    # 127.0.0.1 is authorized by default; scan one closed port range (fast)
    r = client.post("/api/redteam/scan", headers=engineer_headers,
                    json={"target": "127.0.0.1", "ports": "59999-60000", "timeout": 0.3})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "completed"
    assert "result" in body
    assert body["scanner"] in ("nmap", "builtin")

    r = client.get("/api/redteam/scans", headers=engineer_headers)
    assert any(s["target"] == "127.0.0.1" for s in r.json())


# ---------------------------------------------------------------- threat intel

def test_intel_lookup_local_only_no_fake_provider_data(client, analyst_headers):
    """Without API keys configured, providers must report not_configured —
    and the response must still include a clearly-labelled local assessment."""
    r = client.post("/api/intel/lookup", headers=analyst_headers,
                    json={"value": "203.0.113.5"})
    assert r.status_code == 200
    body = r.json()
    assert body["virustotal"]["status"] in ("not_configured", "error", "no_data")
    assert "not fabricat" not in body["virustotal"].get("message", "").lower()
    assert body["virustotal"].get("status") != "ok" or "detection_ratio" in body["virustotal"]
    assert "local_risk" in body
    assert "locally" in body["sources_note"]

    # saved indicator is listable
    r = client.get("/api/intel/indicators", headers=analyst_headers)
    assert any(i["indicator"] == "203.0.113.5" for i in r.json()["items"])


def test_intel_rejects_invalid_indicator(client, analyst_headers):
    r = client.post("/api/intel/lookup", headers=analyst_headers,
                    json={"value": "not-an-indicator!!"})
    assert r.status_code == 400


def test_intel_investigation_persists(client, analyst_headers):
    r = client.post("/api/intel/lookup", headers=analyst_headers,
                    json={"value": "198.51.100.7"})
    ind_id = r.json()["indicator"]["id"]
    r = client.post(f"/api/intel/indicators/{ind_id}/investigation",
                    headers=analyst_headers,
                    json={"verdict": "malicious", "confidence": "high",
                          "notes": "Matches C2 range from vendor advisory"})
    assert r.status_code == 201
    r = client.get(f"/api/intel/indicators/{ind_id}", headers=analyst_headers)
    assert r.json()["indicator"]["reputation"] == "malicious"
    assert r.json()["investigations"][0]["verdict"] == "malicious"


# ---------------------------------------------------------------- automation

def test_automation_catalog_and_run(client, analyst_headers):
    r = client.get("/api/automation", headers=analyst_headers)
    tasks = {t["key"]: t for t in r.json()["tasks"]}
    assert set(tasks) >= {"failed_login_analyzer", "suspicious_ip_analyzer",
                          "file_integrity_checker", "security_log_analyzer",
                          "system_info_collector", "security_config_checker",
                          "incident_report_generator"}

    r = client.post("/api/automation/system_info_collector/run", headers=analyst_headers)
    assert r.status_code == 200
    run = r.json()
    assert run["status"] == "success"
    assert "hostname" in run["result"]["output"]

    r = client.post("/api/automation/failed_login_analyzer/run", headers=analyst_headers)
    assert r.status_code == 200
    assert "top_sources" in r.json()["result"]["output"]

    r = client.get("/api/automation/history/all", headers=analyst_headers)
    assert r.json()["total"] >= 2

    r = client.get("/api/automation/failed_login_analyzer/history", headers=analyst_headers)
    assert r.status_code == 200 and r.json()


def test_automation_role_gating(client, viewer_headers):
    r = client.post("/api/automation/system_info_collector/run", headers=viewer_headers)
    assert r.status_code in (403, 200)  # system_info allows viewer; use a restricted one:
    r = client.post("/api/automation/file_integrity_checker/run", headers=viewer_headers)
    assert r.status_code == 403


# ---------------------------------------------------------------- reports

def test_report_generation_all_formats(client, admin_headers):
    for fmt in ("json", "csv", "pdf"):
        r = client.post("/api/reports/generate", headers=admin_headers,
                        json={"report_type": "soc_activity", "format": fmt, "days": 1})
        assert r.status_code == 200, (fmt, r.text)
        report_id = r.json()["id"]
        r = client.get(f"/api/reports/{report_id}/download", headers=admin_headers)
        assert r.status_code == 200
        assert len(r.content) > 10

    r = client.get("/api/reports", headers=admin_headers)
    assert r.json()["items"]


def test_audit_log_records_actions(client, admin_headers, analyst_headers):
    client.post("/api/detection/run", headers=analyst_headers)
    r = client.get("/api/admin/audit-logs", headers=admin_headers,
                   params={"action": "detection_run"})
    assert r.status_code == 200
    assert r.json()["total"] >= 1
    # non-admin cannot read audit logs
    r = client.get("/api/admin/audit-logs", headers=analyst_headers)
    assert r.status_code == 403
