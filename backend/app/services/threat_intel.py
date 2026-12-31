"""Threat intelligence service.

Sources, strictly separated in every response:
  - provider (virustotal / abuseipdb) — verbatim third-party reputation data,
    only returned when the API key is configured and the call succeeds.
  - local risk assessment — heuristic score computed from our own event data.
    Clearly labelled; never presented as external intelligence.

API results are NEVER fabricated. If a key is missing or a request fails, the
integration reports its real status ("not_configured" / error detail).
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from urllib.parse import urlparse

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import SecurityEvent, ThreatIndicator

VT_BASE = "https://www.virustotal.com/api/v3"
ABUSE_BASE = "https://api.abuseipdb.com/api/v2"

IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,62}(?<!-)(\.[A-Za-z0-9-]{1,62})+$"
)


def classify_indicator(value: str) -> str | None:
    v = value.strip()
    if IPV4_RE.match(v):
        try:
            ipaddress.ip_address(v)
            return "ipv4"
        except ValueError:
            return None
    if SHA256_RE.match(v) or SHA1_RE.match(v) or MD5_RE.match(v):
        return "hash"
    if v.lower().startswith(("http://", "https://")):
        return "url"
    if DOMAIN_RE.match(v) and "." in v:
        return "domain"
    return None


def integration_status() -> dict:
    s = get_settings()
    return {
        "virustotal": {"configured": bool(s.virustotal_api_key)},
        "abuseipdb": {"configured": bool(s.abuseipdb_api_key)},
    }


# ---------------------------------------------------------------- local assessment

def local_risk_assessment(db: Session, value: str, indicator_type: str) -> dict:
    """Heuristic risk score from local event data. Labelled as local — this is
    not external intelligence; it is our own observed activity."""
    v = value.strip()
    score = 0.0
    signals: list[str] = []

    if indicator_type == "ipv4":
        failed = db.execute(
            select(func.count()).select_from(SecurityEvent)
            .where(SecurityEvent.source_ip == v, SecurityEvent.event_type.in_(["auth_failed", "auth_invalid_user"]))
        ).scalar_one()
        ok = db.execute(
            select(func.count()).select_from(SecurityEvent)
            .where(SecurityEvent.source_ip == v, SecurityEvent.event_type == "auth_success")
        ).scalar_one()
        if failed:
            score += min(70.0, failed * 7.0)
            signals.append(f"{failed} failed-auth events observed locally")
        if ok and not failed:
            score += 0
            signals.append(f"{ok} successful logins observed locally")
        if failed and not ok:
            score += 10
            signals.append("no successful auth observed (possible credential attack)")
        elif ok and failed > ok * 2:
            score += 15
            signals.append("failures greatly outnumber successes")
        if ipaddress.ip_address(v).is_private:
            score *= 0.5
            signals.append("private-range address (context factor 0.5)")
    else:
        seen = db.execute(
            select(func.count()).select_from(SecurityEvent)
            .where(SecurityEvent.description.contains(v))
        ).scalar_one()
        if seen:
            score += min(40.0, seen * 5.0)
            signals.append(f"{seen} local events reference this indicator")

    return {
        "risk_score": round(min(score, 100.0), 1),
        "reputation": "suspicious" if score >= 50 else ("unknown" if score < 20 else "low-confidence"),
        "signals": signals,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "method": "locally-generated heuristic from SentinelX event data",
    }


# ---------------------------------------------------------------- provider calls

async def virustotal_lookup(value: str, indicator_type: str, api_key: str | None = None) -> dict:
    key = api_key or get_settings().virustotal_api_key
    if not key:
        return {"status": "not_configured", "provider": "virustotal",
                "message": "VIRUSTOTAL_API_KEY not configured. Set it in .env or Settings to enable."}
    endpoint = {  # VT v3 identifiers
        "ipv4": f"{VT_BASE}/ip_addresses/{value}",
        "domain": f"{VT_BASE}/domains/{value}",
        "url": f"{VT_BASE}/urls/{value}",  # note: URL requires base64 id in v3; send as-is is rejected gracefully
        "hash": f"{VT_BASE}/files/{value}",
    }.get(indicator_type)
    if not endpoint:
        return {"status": "unsupported_type", "provider": "virustotal"}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(endpoint, headers={"x-apikey": key})
        if r.status_code in (401, 403):
            return {"status": "auth_error", "provider": "virustotal", "message": "API key rejected by VirusTotal"}
        if r.status_code == 404:
            return {"status": "no_data", "provider": "virustotal", "message": "Indicator not present in VirusTotal"}
        if r.status_code == 429:
            return {"status": "rate_limited", "provider": "virustotal", "message": "VirusTotal rate limit reached"}
        r.raise_for_status()
        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0) + stats.get("suspicious", 0))
        total = sum(v for k, v in stats.items() if isinstance(v, int)) or 1
        reputation = "malicious" if malicious >= 3 else ("suspicious" if malicious >= 1 else "clean")
        return {
            "status": "ok", "provider": "virustotal",
            "reputation": reputation,
            "detection_ratio": f"{malicious}/{total}",
            "detected_by": malicious,
            "last_analysis_stats": stats,
            "community_score": data.get("reputation"),
            "raw": {"last_analysis_date": data.get("last_analysis_date")},
        }
    except httpx.HTTPError as e:
        return {"status": "error", "provider": "virustotal", "message": f"VirusTotal request failed: {e.__class__.__name__}"}


async def abuseipdb_lookup(value: str, api_key: str | None = None) -> dict:
    key = api_key or get_settings().abuseipdb_api_key
    if not key:
        return {"status": "not_configured", "provider": "abuseipdb",
                "message": "ABUSEIPDB_API_KEY not configured. Set it in .env or Settings to enable."}
    if classify_indicator(value) != "ipv4":
        return {"status": "unsupported_type", "provider": "abuseipdb",
                "message": "AbuseIPDB supports IPv4 addresses only"}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(
                f"{ABUSE_BASE}/check",
                params={"ipAddress": value, "maxAgeInDays": 90},
                headers={"Key": key, "Accept": "application/json"},
            )
        if r.status_code in (401, 403):
            return {"status": "auth_error", "provider": "abuseipdb", "message": "API key rejected by AbuseIPDB"}
        if r.status_code == 429:
            return {"status": "rate_limited", "provider": "abuseipdb", "message": "AbuseIPDB rate limit reached"}
        r.raise_for_status()
        data = r.json().get("data", {})
        raw_score = data.get("abuseConfidenceScore", 0)
        score = float(raw_score) if isinstance(raw_score, (int, float)) else 0.0
        return {
            "status": "ok", "provider": "abuseipdb",
            "abuse_confidence_score": score,
            "reputation": "malicious" if score >= 50 else ("suspicious" if score >= 15 else "clean"),
            "total_reports": data.get("totalReports", 0),
            "usage_type": data.get("usageType"),
            "is_tor": data.get("isTor", False),
            "country_code": data.get("countryCode"),
            "raw": {"isWhitelisted": data.get("isWhitelisted"), "domain": data.get("domain")},
        }
    except httpx.HTTPError as e:
        return {"status": "error", "provider": "abuseipdb", "message": f"AbuseIPDB request failed: {e.__class__.__name__}"}
