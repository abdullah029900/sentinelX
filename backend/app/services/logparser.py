"""Log normalization service.

Parses and normalizes raw log formats into SecurityEvent records:
  - Linux authentication logs (sshd, sudo, su — auth.log / secure style)
  - Windows Event Log lines (classic "EventID 4625" text or JSON events)
  - Generic syslog
  - JSON-lines (already-structured events)

This is heuristic parsing, not definitive forensic reconstruction — parse
failures are stored as `unparsed` severity info so nothing is silently dropped.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from .. import schemas  # noqa: F401  (typing only)
from ..models import SecurityEvent


# ---------------------------------------------------------------- structures

@dataclass
class ParsedEvent:
    event_type: str
    category: str
    severity: str
    description: str
    source_ip: str | None = None
    timestamp: datetime | None = None
    raw: str = ""


# ---------------------------------------------------------------- linux auth log

# e.g. "Dec 31 09:14:22 srv01 sshd[2431]: Failed password for invalid user admin from 203.0.113.5 port 41222 ssh2"
LINUX_TS = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"

MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

RE_FAILED_PASS = re.compile(
    rf"(?:{LINUX_TS}\s+)?(?P<host>[\w\-\.]+)\s+(?P<proc>[\w\-\.]+)(?:\[\d+\])?:\s*"
    r"Failed password for (?:(?P<invalid>invalid user )?)(?P<user>\S+) from (?P<ip>[\d\.a-fA-F:]+) port (?P<port>\d+)",
)
RE_ACCEPTED = re.compile(
    rf"(?:{LINUX_TS}\s+)?(?P<host>[\w\-\.]+)\s+(?P<proc>sshd)(?:\[\d+\])?:\s*"
    r"Accepted (?:password|publickey|key-interactive) for (?P<user>\S+) from (?P<ip>[\d\.a-fA-F:]+) port \d+",
)
RE_BREAKIN = re.compile(r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>[\d\.a-fA-F:]+) port \d+ \[preauth\]")
RE_INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d\.a-fA-F:]+)")
RE_SUDO = re.compile(r"(?P<user>\S+)\s*:.*COMMAND=.*|sudo:\s+(?P<user2>\S+)")
RE_USERADD = re.compile(r"new user: name=(?P<user>\S+)")
RE_SSHD_BANNER = re.compile(r"Received disconnect|Unable to negotiate|banner exchange")


def _linux_dt(line: str) -> datetime | None:
    m = re.match(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})", line)
    if not m:
        return None
    year = datetime.utcnow().year  # syslog omits year
    return datetime(year, MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))


def parse_linux_auth(line: str) -> ParsedEvent:
    """Normalize a Linux auth.log line into an event."""
    host = "unknown-host"
    m_host = re.match(rf"(?:{LINUX_TS}\s+)?([\w\-\.]+)\s", line)
    if m_host:
        host = m_host.group(1)

    m = RE_FAILED_PASS.search(line)
    if m:
        user = m.group("user")
        extra = "invalid user " if m.group("invalid") else ""
        return ParsedEvent(
            event_type="auth_failed",
            category="authentication",
            severity="medium",
            description=f"Failed password for {extra}user '{user}' from {m.group('ip')}",
            source_ip=m.group("ip"),
            timestamp=_linux_dt(line),
            raw=line,
        )

    m = RE_ACCEPTED.search(line)
    if m:
        return ParsedEvent(
            event_type="auth_success",
            category="authentication",
            severity="info",
            description=f"Successful login for user '{m.group('user')}' from {m.group('ip')}",
            source_ip=m.group("ip"),
            timestamp=_linux_dt(line),
            raw=line,
        )

    if RE_INVALID_USER.search(line):
        m = RE_INVALID_USER.search(line)
        return ParsedEvent(
            event_type="auth_invalid_user",
            category="authentication",
            severity="medium",
            description=f"Invalid username '{m.group('user')}' from {m.group('ip')}",
            source_ip=m.group("ip"),
            timestamp=_linux_dt(line),
            raw=line,
        )

    if RE_USERADD.search(line):
        m = RE_USERADD.search(line)
        return ParsedEvent(
            event_type="account_created",
            category="account_management",
            severity="low",
            description=f"New user account created: '{m.group('user')}'",
            timestamp=_linux_dt(line),
            raw=line,
        )

    if "sudo" in line and "COMMAND=" in line:
        return ParsedEvent(
            event_type="privilege_escalation",
            category="privilege",
            severity="medium",
            description=f"Sudo command executed: {line.split('COMMAND=')[-1][:200]}",
            timestamp=_linux_dt(line),
            raw=line,
        )

    if re.search(r"user added to group|usermod", line, re.I):
        return ParsedEvent(
            event_type="group_membership_change",
            category="privilege",
            severity="high",
            description="User group membership modified (potential privilege escalation)",
            timestamp=_linux_dt(line),
            raw=line,
        )

    if "session opened for user root" in line or re.search(r"su\[\d+\]:\s+Successful", line):
        return ParsedEvent(
            event_type="root_session",
            category="privilege",
            severity="medium",
            description="Root session opened (su)",
            timestamp=_linux_dt(line),
            raw=line,
        )

    if RE_BREAKIN.search(line):
        return ParsedEvent(
            event_type="preauth_disconnect",
            category="authentication",
            severity="low",
            description="Connection closed during pre-authentication",
            timestamp=_linux_dt(line),
            raw=line,
        )

    if RE_SSHD_BANNER.search(line):
        return ParsedEvent(
            event_type="ssh_anomaly",
            category="authentication",
            severity="low",
            description="SSH negotiation anomaly",
            timestamp=_linux_dt(line),
            raw=line,
        )

    return ParsedEvent(
        event_type="generic_auth",
        category="authentication",
        severity="info",
        description=line[:300] or "unclassified auth log entry",
        timestamp=_linux_dt(line),
        raw=line,
    )


# ---------------------------------------------------------------- windows event log

# Classic text form: "2024-12-31 09:14:22 SERVER01 Agent 4625 Failed logon ..."
WIN_TS = r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
RE_WIN = re.compile(
    rf"(?P<ts>{WIN_TS})?\s*(?P<host>[\w\-\.]+)?\s*(?:Agent|Security)?\s*(?P<eid>\d{{3,5}})\s+(?P<rest>.*)"
)

# Common Windows security event IDs → normalized types
WIN_EVENT_MAP = {
    "4624": ("auth_success", "authentication", "info", "Successful logon"),
    "4625": ("auth_failed", "authentication", "medium", "Failed logon attempt"),
    "4648": ("auth_explicit_creds", "authentication", "low", "Logon with explicit credentials"),
    "4672": ("admin_logon", "privilege", "info", "Administrative logon (special privileges assigned)"),
    "4720": ("account_created", "account_management", "high", "User account created"),
    "4722": ("account_enabled", "account_management", "medium", "User account enabled"),
    "4726": ("account_deleted", "account_management", "high", "User account deleted"),
    "4728": ("group_membership_change", "privilege", "high", "Member added to security-enabled global group"),
    "4732": ("group_membership_change", "privilege", "high", "Member added to security-enabled local group"),
    "4688": ("process_created", "process", "info", "New process created"),
    "4698": ("scheduled_task_created", "persistence", "high", "Scheduled task created"),
    "5145": ("network_share", "network", "info", "Network share access"),
    "1102": ("audit_cleared", "defense_evasion", "critical", "Security audit log cleared"),
    "7045": ("service_installed", "persistence", "high", "New service installed"),
}


def _win_dt(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("T", " ").split(".")[0])
    except ValueError:
        return None


def parse_windows(line: str) -> ParsedEvent:
    m = RE_WIN.search(line)
    eid = ""
    ts = None
    host = "unknown-host"
    rest = line
    if m:
        eid = m.group("eid") or ""
        ts = _win_dt(m.group("ts"))
        host = m.group("host") or "unknown-host"
        rest = m.group("rest") or line

    et, cat, sev, desc = WIN_EVENT_MAP.get(eid, ("windows_event", "system", "info", f"Windows event {eid}"))

    ip = re.search(r"Source Network Address:\s*([\d\.]+)", line) or re.search(
        r"from\s+([\d\.]+)", rest)
    return ParsedEvent(
        event_type=et,
        category=cat,
        severity=sev,
        description=f"{desc}" + (f" — {rest.strip()[:160]}" if rest.strip() and desc != rest else ""),
        source_ip=ip.group(1) if ip else None,
        timestamp=ts,
        raw=line,
    )


# ---------------------------------------------------------------- JSON lines

def parse_json_line(line: str, default_source: str = "json") -> ParsedEvent:
    obj = json.loads(line)
    ts = obj.get("timestamp") or obj.get("@timestamp") or obj.get("time")
    if isinstance(ts, str):
        try:
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            ts = None
    return ParsedEvent(
        event_type=obj.get("event_type") or obj.get("type") or "json_event",
        category=obj.get("category") or "other",
        severity=str(obj.get("severity") or "info").lower(),
        description=str(obj.get("description") or obj.get("message") or "JSON event")[:300],
        source_ip=obj.get("source_ip") or obj.get("src_ip") or obj.get("ip"),
        timestamp=ts,
        raw=line,
    )


# ---------------------------------------------------------------- dispatcher

def normalize(content: str, log_type: str) -> list[ParsedEvent]:
    """Normalize a chunk of log content into parsed events (best effort, line by line)."""
    events: list[ParsedEvent] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            if log_type == "json":
                events.append(parse_json_line(line))
            elif log_type == "windows_event":
                events.append(parse_windows(line))
            else:  # linux_auth, syslog, raw
                if line.startswith("{"):
                    events.append(parse_json_line(line))
                else:
                    events.append(parse_linux_auth(line))
        except (json.JSONDecodeError, ValueError):
            events.append(ParsedEvent(
                event_type="unparsed",
                category="other",
                severity="info",
                description=f"Unparsed log entry: {line[:200]}",
                raw=line,
            ))
    return events


def to_model(parsed: ParsedEvent, source: str) -> SecurityEvent:
    return SecurityEvent(
        source=source,
        source_ip=parsed.source_ip,
        event_type=parsed.event_type,
        category=parsed.category,
        severity=parsed.severity if parsed.severity in
        ("critical", "high", "medium", "low", "info") else "info",
        description=parsed.description,
        raw_log=parsed.raw,
        timestamp=parsed.timestamp or datetime.utcnow(),
    )
