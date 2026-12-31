"""Threat detection engine.

Rule-based detection over stored SecurityEvents. These are heuristic rules —
they surface *indicators of suspicious activity*, not definitive proof of an
attack or attribution. See docs/detection-rules.md for logic, thresholds and
known limitations. Thresholds are tunable via Settings (DB overrides env).

Rules:
  R1 brute_force          — ≥N auth_failed from one source_ip in M minutes
  R2 failed_login_burst   — ≥N auth_failed for one user account in M minutes
  R3 off_hours_login      — successful logon between OFF_HOURS_START..END
  R4 invalid_user_sweep   — many distinct invalid usernames from one source
  R5 account_creation     — account_created events (outside maintenance)
  R6 privilege_escalation — sudo/su/group-membership indicators
  R7 suspicious_process   — process execution matching suspicious patterns
  R8 unusual_auth_volume  — auth volume per source far above baseline
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from ..models import AppSetting, SecurityEvent

DETECTION_RULES = [
    {"id": "brute_force", "name": "Repeated failed logins (brute-force indicator)", "threshold_key": "brute_force_threshold"},
    {"id": "failed_login_burst", "name": "Account-targeted failed login burst", "threshold_key": "failed_login_alert_threshold"},
    {"id": "off_hours_login", "name": "Off-hours successful logon", "threshold_key": None},
    {"id": "invalid_user_sweep", "name": "Invalid-username sweep (user enumeration)", "threshold_key": "brute_force_threshold"},
    {"id": "account_creation", "name": "User account creation observed", "threshold_key": None},
    {"id": "privilege_escalation", "name": "Privilege escalation indicator", "threshold_key": None},
    {"id": "suspicious_process", "name": "Suspicious process execution pattern", "threshold_key": None},
    {"id": "unusual_auth_volume", "name": "Unusual authentication volume", "threshold_key": "failed_login_alert_threshold"},
]

SUSPICIOUS_PROCESS_PATTERNS = [
    "mimikatz", "psexec", "wce.exe", "hashdump", "golden ticket", "lsass",
    "/dev/tcp", "nc -e", "bash -i >&", "meterpreter", "metasploit",
    "nmap -s", "hydra ", "medusa ", "sqlmap", "john --", "hashcat",
]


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

    Each finding: rule_id, title, severity, description, matching events.
    Callers create Alert/Incident records from findings.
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
    invalid_users_by_ip: dict[str, set[str]] = defaultdict(set)
    off_hours: list[SecurityEvent] = []
    account_creations: list[SecurityEvent] = []
    priv_esc: list[SecurityEvent] = []
    suspicious_proc: list[SecurityEvent] = []
    ohs, ohe = th["off_hours_start"], th["off_hours_end"]
    user_re = None
    try:
        import re
        user_re = re.compile(r"for (?:invalid user )?(\S+) from")
    except Exception:
        user_re = None

    for e in events:
        if e.event_type in ("auth_failed", "auth_invalid_user") and e.source_ip:
            failed_by_ip[e.source_ip].append(e)
            if user_re and e.description:
                m = user_re.search(e.description)
                if m:
                    failed_by_user[m.group(1)] += 1
            if e.event_type == "auth_invalid_user" and user_re:
                m = re.search(r"Invalid user (\S+)", e.description or "")
                if m:
                    invalid_users_by_ip[e.source_ip].add(m.group(1))
        elif e.event_type == "auth_success":
            ok_by_ip[e.source_ip or ""] += 1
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

    return findings
