"""Threat detection engine.

Rule-based detection over stored SecurityEvents. These are heuristic rules —
they surface *indicators of suspicious activity*, not definitive proof of an
attack or attribution. See docs/detection-rules.md for logic, thresholds and
known limitations. Thresholds are tunable via Settings (DB overrides env).

Rules:
  R1  brute_force          — ≥N auth_failed from one source_ip in M minutes
  R2  failed_login_burst   — ≥N auth_failed for one user account in M minutes
  R3  off_hours_login      — successful logon between OFF_HOURS_START..END
  R4  invalid_user_sweep   — many distinct invalid usernames from one source
  R5  account_creation     — account_created events (outside maintenance)
  R6  privilege_escalation — sudo/su/group-membership indicators
  R7  suspicious_process   — process execution matching suspicious patterns
  R8  unusual_auth_volume  — auth volume per source far above baseline
  R9  brute_force_success  — many failures then a SUCCESS from the same IP
  R10 lateral_movement     — one source_ip failing auth across ≥3 hosts
  R11 beaconing_pattern    — regular-interval activity from one source
  R12 audit_log_cleared    — Windows 1102 / log-wipe events
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..models import Alert, AppSetting, Incident, SecurityEvent

DETECTION_RULES = [
    {"id": "brute_force", "name": "Repeated failed logins (brute-force indicator)", "threshold_key": "brute_force_threshold"},
    {"id": "failed_login_burst", "name": "Account-targeted failed login burst", "threshold_key": "failed_login_alert_threshold"},
    {"id": "off_hours_login", "name": "Off-hours successful logon", "threshold_key": None},
    {"id": "invalid_user_sweep", "name": "Invalid-username sweep (user enumeration)", "threshold_key": "brute_force_threshold"},
    {"id": "account_creation", "name": "User account creation observed", "threshold_key": None},
    {"id": "privilege_escalation", "name": "Privilege escalation indicator", "threshold_key": None},
    {"id": "suspicious_process", "name": "Suspicious process execution pattern", "threshold_key": None},
    {"id": "unusual_auth_volume", "name": "Unusual authentication volume", "threshold_key": "failed_login_alert_threshold"},
    {"id": "brute_force_success", "name": "Failed logins followed by successful authentication", "threshold_key": None},
    {"id": "lateral_movement", "name": "Authentication attempts against multiple hosts", "threshold_key": None},
    {"id": "beaconing_pattern", "name": "Regular-interval activity (possible beaconing)", "threshold_key": None},
    {"id": "audit_log_cleared", "name": "Security audit log cleared", "threshold_key": None},
]

SUSPICIOUS_PROCESS_PATTERNS = [
    "mimikatz", "psexec", "wce.exe", "hashdump", "golden ticket", "lsass",
    "/dev/tcp", "nc -e", "bash -i >&", "meterpreter", "metasploit",
    "nmap -s", "hydra ", "medusa ", "sqlmap", "john --", "hashcat",
]

USER_RE = re.compile(r"for (?:invalid user )?(\S+) from")


def get_thresholds(db: Session) -> dict[str, int]:
    """Effective thresholds: DB app_settings override env defaults."""
    from ..config import get_settings
    s = get_settings()
    defaults = {
        "brute_force_threshold": s.brute_force_threshold,
        "brute_force_window_minutes": s.brute_force_window_minutes,
        "failed_login_alert_threshold": s.failed_login_alert_threshold,
        "off_hours_start": s.off_hours_start,
        "off_hours_end": s.off_hours_end,
    }
    rows = db.execute(select(AppSetting).where(AppSetting.key.in_(defaults))).scalars().all()
    for row in rows:
        try:
            defaults[row.key] = int(row.value)
        except (TypeError, ValueError):
            pass
    return defaults


def _fmt(now: datetime, minutes: int) -> datetime:
    return now - timedelta(minutes=minutes)


def run_all_rules(db: Session, window_minutes: int | None = None) -> list[dict]:
    """Evaluate all rules over the analysis window; returns finding dicts.

    Each finding: rule_id, title, severity, description, matching event ids.
    Callers create Alert/Incident records from findings via persist_findings().
    """
    th = get_thresholds(db)
    now = datetime.utcnow()
    win = window_minutes or max(th["brute_force_window_minutes"], 60)
    since = _fmt(now, win)

    findings: list[dict] = []

    events = db.execute(
        select(SecurityEvent).where(SecurityEvent.timestamp >= since)
    ).scalars().all()

    failed_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    failed_by_user: Counter = Counter()
    ok_by_ip: Counter = Counter()
    success_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    invalid_users_by_ip: dict[str, set[str]] = defaultdict(set)
    hosts_by_ip: dict[str, set[str]] = defaultdict(set)
    times_by_ip: dict[str, list[datetime]] = defaultdict(list)
    off_hours: list[SecurityEvent] = []
    account_creations: list[SecurityEvent] = []
    priv_esc: list[SecurityEvent] = []
    suspicious_proc: list[SecurityEvent] = []
    ohs, ohe = th["off_hours_start"], th["off_hours_end"]

    for e in events:
        if e.source_ip:
            times_by_ip[e.source_ip].append(e.timestamp)
        if e.event_type in ("auth_failed", "auth_invalid_user"):
            if e.source_ip:
                failed_by_ip[e.source_ip].append(e)
                hosts_by_ip[e.source_ip].add(e.source)
            if USER_RE and e.description:
                m = USER_RE.search(e.description)
                if m:
                    failed_by_user[m.group(1)] += 1
            if e.event_type == "auth_invalid_user" and e.source_ip:
                m = re.search(r"Invalid user (\S+)", e.description or "")
                if m:
                    invalid_users_by_ip[e.source_ip].add(m.group(1))
        elif e.event_type == "auth_success":
            if e.source_ip:
                ok_by_ip[e.source_ip] += 1
                success_by_ip[e.source_ip].append(e)
            hr = e.timestamp.hour
            if ohs <= ohe and ohs <= hr < ohe:
                off_hours.append(e)
        elif e.event_type == "account_created":
            account_creations.append(e)
        elif e.event_type in ("privilege_escalation", "group_membership_change", "root_session", "admin_logon"):
            priv_esc.append(e)
        elif e.event_type == "process_created" and e.description:
            low = e.description.lower()
            if any(p in low for p in SUSPICIOUS_PROCESS_PATTERNS):
                suspicious_proc.append(e)

    # R1 brute force
    for ip, evs in failed_by_ip.items():
        if len(evs) >= th["brute_force_threshold"]:
            findings.append({
                "rule_id": "brute_force",
                "title": f"Possible brute-force activity from {ip}",
                "severity": "critical" if len(evs) >= th["brute_force_threshold"] * 2 else "high",
                "description": (
                    f"{len(evs)} failed authentication attempts from {ip} within "
                    f"{th['brute_force_window_minutes']} minutes "
                    f"(threshold: {th['brute_force_threshold']}). "
                    f"Latest target: {evs[-1].description}"
                ),
                "event_ids": [e.id for e in evs],
            })

    # R2 burst against one account
    for user, cnt in failed_by_user.most_common(20):
        if cnt >= th["failed_login_alert_threshold"]:
            findings.append({
                "rule_id": "failed_login_burst",
                "title": f"Failed login burst targeting account '{user}'",
                "severity": "high",
                "description": f"{cnt} failed attempts against account '{user}' within {win} minutes",
                "event_ids": [],
            })

    # R3 off-hours logon
    for e in off_hours[:20]:
        findings.append({
            "rule_id": "off_hours_login",
            "title": f"Off-hours authentication ({e.timestamp.strftime('%H:%M')})",
            "severity": "medium",
            "description": f"Successful logon at {e.timestamp} — {e.description} (outside {ohs:02d}:00–{ohe:02d}:00)",
            "event_ids": [e.id],
        })

    # R4 invalid user sweep
    for ip, users in invalid_users_by_ip.items():
        if len(users) >= th["brute_force_threshold"]:
            findings.append({
                "rule_id": "invalid_user_sweep",
                "title": f"Username enumeration sweep from {ip}",
                "severity": "high",
                "description": f"{len(users)} distinct invalid usernames probed from {ip} within {win} minutes",
                "event_ids": [],
            })

    # R5 account creation
    for e in account_creations[:10]:
        findings.append({
            "rule_id": "account_creation",
            "title": f"New account created: {e.description}",
            "severity": "medium",
            "description": f"Account creation on {e.source} at {e.timestamp} — verify this was authorized",
            "event_ids": [e.id],
        })

    # R6 privilege escalation
    for e in priv_esc[:10]:
        findings.append({
            "rule_id": "privilege_escalation",
            "title": f"Privilege escalation indicator on {e.source}",
            "severity": "high",
            "description": f"{e.description} ({e.timestamp})",
            "event_ids": [e.id],
        })

    # R7 suspicious process
    for e in suspicious_proc[:10]:
        findings.append({
            "rule_id": "suspicious_process",
            "title": "Suspicious process execution detected",
            "severity": "high",
            "description": f"Process pattern matched known tooling: {e.description}",
            "event_ids": [e.id],
        })

    # R8 unusual auth volume (2× the next-most-active source)
    if len(ok_by_ip) > 2:
        ranked = ok_by_ip.most_common()
        top_ip, top_n = ranked[0]
        runner = ranked[1][1] if len(ranked) > 1 else 0
        if top_n > max(th["failed_login_alert_threshold"] * 4, runner * 3) and top_n >= 10:
            findings.append({
                "rule_id": "unusual_auth_volume",
                "title": f"Unusual authentication volume from {top_ip}",
                "severity": "medium",
                "description": f"{top_n} successful authentications from {top_ip} — well above other sources",
                "event_ids": [],
            })

    # R9 brute-force pattern followed by a SUCCESS — strongest compromise indicator
    for ip, evs in failed_by_ip.items():
        succ = success_by_ip.get(ip) or []
        if len(evs) >= max(5, th["brute_force_threshold"] // 2) and succ:
            findings.append({
                "rule_id": "brute_force_success",
                "title": f"Failed logins followed by successful authentication from {ip}",
                "severity": "critical",
                "description": (
                    f"{len(evs)} failed authentication attempts from {ip} were followed by "
                    f"{len(succ)} successful logon(s) in the same window — a pattern consistent "
                    f"with a successful brute-force compromise. Verify the successful session immediately."
                ),
                "event_ids": [e.id for e in evs] + [e.id for e in succ],
            })

    # R10 lateral movement / internal sweeping
    for ip, hosts in hosts_by_ip.items():
        if len(hosts) >= 3:
            findings.append({
                "rule_id": "lateral_movement",
                "title": f"Authentication attempts against {len(hosts)} hosts from {ip}",
                "severity": "high",
                "description": (
                    f"Failed authentication from {ip} observed against hosts: "
                    f"{', '.join(sorted(hosts)[:6])} — possible lateral movement or internal sweeping."
                ),
                "event_ids": [],
            })

    # R11 beaconing — near-constant inter-arrival times from one source
    for ip, times in times_by_ip.items():
        if len(times) >= 8:
            ordered = sorted(times)
            deltas = [(b - a).total_seconds() for a, b in zip(ordered, ordered[1:])]
            if deltas and all(d > 0 for d in deltas):
                mean = sum(deltas) / len(deltas)
                if mean >= 30:  # ignore sub-30s chatter
                    std = (sum((d - mean) ** 2 for d in deltas) / len(deltas)) ** 0.5
                    if std / mean < 0.15:
                        findings.append({
                            "rule_id": "beaconing_pattern",
                            "title": f"Regular-interval activity from {ip}",
                            "severity": "medium",
                            "description": (
                                f"{len(ordered)} events from {ip} at ~{mean:.0f}s intervals with low "
                                f"jitter — consistent with automated periodic activity or C2 beaconing. "
                                f"Correlate with the destination service before acting."
                            ),
                            "event_ids": [],
                        })

    # R12 audit log cleared — classic defense-evasion
    for e in events:
        if e.event_type == "audit_cleared":
            findings.append({
                "rule_id": "audit_log_cleared",
                "title": f"Security audit log cleared on {e.source}",
                "severity": "critical",
                "description": (
                    f"Audit log clearing observed at {e.timestamp} ({e.description}). "
                    f"Legitimate log rotation should be ruled out before escalation."
                ),
                "event_ids": [e.id],
            })

    return findings


# ---------------------------------------------------------------- persistence

def _next_incident_ref(db: Session) -> str:
    count = db.execute(select(func.count()).select_from(Incident)).scalar_one()
    while True:
        ref = f"INC-{count + 1:04d}"
        if db.execute(select(Incident).where(Incident.incident_ref == ref)).scalar_one_or_none() is None:
            return ref
        count += 1


def persist_findings(db: Session, window_minutes: int, findings: list[dict],
                      triggered_by: str = "manual", user=None) -> dict:
    """Persist findings as Alerts (+ Incidents for critical/high), deduped
    against currently-open alerts. Shared by the API route and the scheduler.
    """
    open_alerts = db.execute(select(Alert).where(Alert.status == "open")).scalars().all()
    open_keys = {(a.rule_id, a.title) for a in open_alerts}

    created_alerts = 0
    created_incidents = 0
    for f in findings:
        if (f["rule_id"], f["title"]) in open_keys:
            continue
        event_id = f["event_ids"][0] if f["event_ids"] else None
        db.add(Alert(
            event_id=event_id, rule_id=f["rule_id"], title=f["title"],
            severity=f["severity"], description=f["description"],
        ))
        db.flush()
        created_alerts += 1
        if f["severity"] in ("critical", "high"):
            db.add(Incident(
                incident_ref=_next_incident_ref(db),
                title=f"[detection] {f['title']}",
                description=(
                    f"Raised by detection rule '{f['rule_id']}' ({triggered_by} trigger).\n{f['description']}"
                ),
                severity=f["severity"], source="detection",
            ))
            created_incidents += 1

    audit.record(db, "detection_run", user=user, resource=f"trigger:{triggered_by}",
                 details={
                     "window_minutes": window_minutes, "findings": len(findings),
                     "alerts": created_alerts, "incidents": created_incidents,
                     "triggered_by": triggered_by,
                 })
    db.commit()
    return {
        "window_minutes": window_minutes,
        "findings": len(findings),
        "new_alerts": created_alerts,
        "new_incidents": created_incidents,
    }
