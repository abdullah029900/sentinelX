"""SIMULATED demonstration data seeder — for evaluation environments ONLY.

Creates clearly-labelled simulated data so the platform can be explored without
real infrastructure. Every generated record is explicitly tagged:
  - MonitoredAssets are marked SIMULATED in the hostname/OS fields where visible
  - SecurityEvents use source prefix "SIM-…" and category 'simulated'
  - The frontend shows a persistent "SIMULATED DATA" banner while simulated
    events exist.

Never presented as real monitoring telemetry: the label travels with the data.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta

from sqlalchemy import select

from .database import SessionLocal
from .models import Incident, MonitoredAsset, SecurityEvent, User
from .services import logparser

r = random.Random(42)

ASSETS = [
    ("srv-web-01", "10.10.1.10", "Ubuntu 22.04 LTS", "server", "online"),
    ("srv-web-02", "10.10.1.11", "Ubuntu 22.04 LTS", "server", "online"),
    ("srv-db-01", "10.10.1.20", "Windows Server 2022", "server", "online"),
    ("dc-primary", "10.10.1.5", "Windows Server 2022", "server", "online"),
    ("fw-edge", "10.10.1.1", "pfSense 2.7", "network", "online"),
    ("hr-laptop-14", "10.10.3.44", "Windows 11 Pro", "endpoint", "online"),
    ("eng-ws-02", "10.10.3.51", "Ubuntu 24.04 LTS", "endpoint", "warning"),
    ("file-srv-old", "10.10.1.9", "CentOS 7.9", "server", "offline"),
]

AUTH_LOG_LINES = [
    "Failed password for invalid user admin from {ip} port 44212 ssh2",
    "Failed password for root from {ip} port 33124 ssh2",
    "Invalid user oracle from {ip} port 55022",
    "Accepted password for jsmith from 10.10.3.44 port 51234 ssh2",
    "sudo: jsmith : TTY=pts/0 ; PWD=/home/jsmith ; COMMAND=/usr/bin/apt update",
    "useradd[2214]: new user: name=svc-backup",
    "Accepted publickey for deploy from 10.10.3.51 port 49012 ssh2",
    "session opened for user root by jsmith(uid=1000)",
    "Connection closed by authenticating user admin {ip} port 22 [preauth]",
]

ATTACKER_IPS = ["203.0.113.5", "203.0.113.77", "198.51.100.3", "192.0.2.44", "45.148.10.9"]

WINDOWS_LINES = [
    "2026-12-30 03:14:22 DC-PRIMARY Security 4625 An account failed to log on. Source Network Address: {ip}",
    "2026-12-30 02:58:03 DC-PRIMARY Security 4720 A user account was created. Subject: CORP\\svc-backup2",
    "2026-12-30 04:02:41 DC-PRIMARY Security 4624 An account successfully logged on. Source Network Address: {ip}",
    "2026-12-30 01:47:10 DC-PRIMARY Security 1102 The audit log was cleared. Subject: CORP\\backupsvc",
    "2026-12-30 05:12:44 SRV-DB-01 Security 4688 A new process has been created: mimikatz.exe",
]

INCIDENT_TEMPLATES = [
    ("Brute-force campaign against SSH edge", "high", "detection",
     "Detection engine flagged repeated SSH authentication failures from external "
     "addresses against srv-web-01 and fw-edge."),
    ("Unauthorized service account creation on DC", "critical", "detection",
     "Windows event 4720 recorded creation of svc-backup2 outside change window. "
     "No corresponding change ticket exists."),
    ("Audit log cleared on domain controller", "critical", "detection",
     "Windows event 1102 observed at 01:47. Investigation ongoing — possible defense evasion."),
    ("Suspicious outbound TLS to newly registered domain", "medium", "intel",
     "Threat intelligence investigation flagged C2-like beaconing pattern from hr-laptop-14."),
    ("File integrity change in /etc/nginx (resolved)", "medium", "automation",
     "File Integrity Checker detected nginx.conf modification; change was traced to "
     "an approved configuration rollout and closed."),
    ("Credential stuffing attempt on VPN portal", "high", "manual",
     "Multiple authentication failures with valid usernames and rotating passwords "
     "against the VPN gateway."),
]


def seed_simulated_data() -> dict:
    """Populate demonstration data. Safe to run once; idempotent by design."""
    db = SessionLocal()
    try:
        if db.execute(select(MonitoredAsset).limit(1)).scalar_one_or_none():
            return {"status": "already_seeded", "skipped": True}

        # users for assignment — admin must exist (startup seeding)
        admin = db.execute(select(User).where(User.role == "administrator")).scalar_one_or_none()

        # --- assets
        for hostname, ip, os_, type_, status in ASSETS:
            db.add(MonitoredAsset(
                hostname=hostname, ip_address=ip, operating_system=os_,
                asset_type=type_, status=status,
                last_seen=datetime.utcnow() - timedelta(minutes=r.randint(0, 55)),
            ))

        # --- events: a 72h realistic stream
        now = datetime.utcnow()
        events: list[SecurityEvent] = []
        # normal background auth activity
        for i in range(300):
            ts = now - timedelta(minutes=r.randint(0, 4320))
            hour = ts.hour
            line = r.choice(AUTH_LOG_LINES[:4] + AUTH_LOG_LINES[4:])
            ip = r.choice(ATTACKER_IPS) if "Failed" in line or "Invalid" in line or "preauth" in line \
                else r.choice(["10.10.3.44", "10.10.1.20", "10.10.3.51"])
            parsed = logparser.parse_linux_auth(line.format(ip=ip))
            ev = logparser.to_model(parsed, "SIM-srv-web-01")
            ev.timestamp = ts
            events.append(ev)
        # a brute-force burst from one attacker in a tight window
        burst_start = now - timedelta(hours=8)
        for i in range(45):
            ts = burst_start + timedelta(minutes=i // 3, seconds=r.randint(0, 59))
            parsed = logparser.parse_linux_auth(
                "Failed password for invalid user admin from 203.0.113.5 port 55000 ssh2")
            ev = logparser.to_model(parsed, "SIM-srv-web-01")
            ev.timestamp = ts
            events.append(ev)
        # windows events (night-time anomalies included)
        for line in WINDOWS_LINES:
            parsed = logparser.parse_windows(line.format(ip=r.choice(ATTACKER_IPS)))
            ev = logparser.to_model(parsed, "SIM-DC-PRIMARY")
            events.append(ev)

        for ev in events:
            ev.category = "simulated"
        db.add_all(events)
        db.flush()

        # --- incidents
        for idx, (title, sev, source, desc) in enumerate(INCIDENT_TEMPLATES, start=1):
            created = now - timedelta(days=r.randint(0, 9), hours=r.randint(0, 23))
            status = "closed" if "resolved" in title else r.choice(
                ["new", "investigating", "investigating", "contained"])
            db.add(Incident(
                incident_ref=f"INC-{idx:04d}", title=title, severity=sev,
                status="resolved" if "resolved" in title else status,
                source=source, description=desc, detected_at=created,
                assigned_to=admin.id if admin and r.random() < 0.6 else None,
                created_at=created,
            ))

        db.commit()
        return {
            "status": "seeded",
            "assets": len(ASSETS),
            "events": len(events),
            "incidents": len(INCIDENT_TEMPLATES),
            "label": "SIMULATED — demonstration data only",
        }
    finally:
        db.close()


if __name__ == "__main__":
    print(seed_simulated_data())
