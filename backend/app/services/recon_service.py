"""Reconnaissance service (authorized passive OSINT).

Domain/DNS/HTTP metadata collection for explicitly authorized targets:
  - DNS records (A/AAAA/MX/NS/TXT/CNAME/SOA) via dnspython
  - IP identification, reverse DNS
  - HTTP response analysis (status, server, redirect, security headers)
  - technology identification from headers
No exploitation, no intrusive probing — read-only lookups.
"""
from __future__ import annotations

import socket
from datetime import datetime

import dns.resolver
import httpx


def _dns_records(domain: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 4.0
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"):
        try:
            answers = resolver.resolve(domain, rtype)
            out[rtype] = [str(r).strip(".") if rtype != "SOA" else str(r).replace(" ", " ") for r in answers][:20]
        except Exception:
            out[rtype] = []
    return out


def _reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, OSError, socket.gaierror):
        return None


def _tech_from_headers(headers: dict[str, str]) -> list[str]:
    techs: list[str] = []
    server = headers.get("server", "")
    if server:
        techs.append(f"Server: {server}")
    powered = headers.get("x-powered-by")
    if powered:
        techs.append(f"Runtime: {powered}")
    gen = headers.get("x-generator")
    if gen:
        techs.append(f"Generator: {gen}")
    via = headers.get("via")
    if via:
        techs.append(f"Proxy: {via}")
    return techs


async def recon(target: str) -> dict:
    """Passive reconnaissance of an authorized domain/host."""
    result: dict = {
        "target": target,
        "performed_at": datetime.utcnow().isoformat() + "Z",
        "dns": {}, "ips": [], "reverse_dns": {}, "http": None, "technologies": [],
        "notes": [],
    }

    if _is_ip(target):
        ips = [target]
    else:
        try:
            info = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
            ips = sorted({i[4][0] for i in info})
        except socket.gaierror:
            ips = []
        result["dns"] = _dns_records(target)

    result["ips"] = ips
    if ips:
        rd = _reverse_dns(ips[0])
        if rd:
            result["reverse_dns"] = {ips[0]: rd}

    for scheme in ("https", "http"):
        try:
            async with httpx.AsyncClient(timeout=12.0, follow_redirects=False, verify=False) as client:
                r = await client.get(f"{scheme}://{target}", headers={"User-Agent": "SentinelX-Recon/1.0"})
            headers = {k.lower(): v for k, v in r.headers.items()}
            result["http"] = {
                "scheme": scheme,
                "status_code": r.status_code,
                "redirect": headers.get("location"),
                "server": headers.get("server"),
                "content_type": headers.get("content-type"),
                "content_length": headers.get("content-length"),
                "title": _title(r.text),
            }
            result["technologies"] = _tech_from_headers(headers)
            if result.get("dns") and not result["dns"].get("A"):
                # HTTP resolved but DNS records unavailable — note it
                result["notes"].append("Service reachable over HTTP but DNS records were not returned by resolver.")
            break
        except httpx.HTTPError:
            continue

    if not result["http"]:
        result["notes"].append("No HTTP/HTTPS service responded on default ports.")

    if not ips:
        result["notes"].append("Target could not be resolved to an IP address.")

    return result


def _is_ip(t: str) -> bool:
    try:
        socket.inet_aton(t)
        return True
    except OSError:
        return False


def _title(html: str) -> str | None:
    import re
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return m.group(1).strip()[:100] if m else None
