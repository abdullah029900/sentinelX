"""Web security assessment service — non-invasive configuration checks.

Performs passive configuration analysis only (headers / TLS / cookies):
  - Security header presence and correctness
  - HTTPS availability & redirect
  - TLS certificate validity window
  - Cookie security attributes (HttpOnly / Secure / SameSite)
  - Basic configuration weaknesses (server banner exposure, methods)

No exploitation, no destructive testing. Findings include severity and
recommendations. Requires the target be explicitly authorized, like all
Red Team functionality.
"""
from __future__ import annotations

import ssl
from datetime import datetime, timedelta
from urllib.parse import urlparse

import httpx


async def assess(url: str) -> dict:
    """Assess one HTTP(S) endpoint; returns findings list + metadata."""
    findings: list[dict] = []
    parsed = urlparse(url)
    host = parsed.hostname or ""
    is_https = parsed.scheme == "https"

    # --- HTTP request ---
    response: httpx.Response | None = None
    request_error: str | None = None
    try:
        async with httpx.AsyncClient(
            timeout=15.0, follow_redirects=True, verify=False
        ) as client:
            response = await client.get(url)
    except httpx.HTTPError as e:
        request_error = f"{e.__class__.__name__}: could not reach target"

    if response is None:
        return {
            "url": url, "reachable": False, "error": request_error,
            "findings": [{
                "id": "target_unreachable",
                "title": "Target not reachable",
                "severity": "info",
                "description": f"The assessment target did not respond: {request_error}",
                "recommendation": "Verify the target is running and authorized for assessment.",
            }],
        }

    headers = {k.lower(): v for k, v in response.headers.items()}

    # --- security headers ---
    expected = {
        "strict-transport-security": ("HTTP Strict Transport Security", "high"),
        "content-security-policy": ("Content Security Policy", "high"),
        "x-content-type-options": ("X-Content-Type-Options", "medium"),
        "x-frame-options": ("X-Frame-Options (clickjacking)", "medium"),
        "referrer-policy": ("Referrer-Policy", "low"),
        "permissions-policy": ("Permissions-Policy", "low"),
    }
    for h, (label, severity) in expected.items():
        if h not in headers:
            findings.append({
                "id": f"missing_header_{h}",
                "title": f"Missing security header: {label}",
                "severity": severity,
                "description": f"The response does not include the '{h}' header.",
                "recommendation": f"Configure the '{h}' response header on the web server / reverse proxy.",
            })

    # --- server banner ---
    server = headers.get("server")
    if server and any(v in server.lower() for v in ("nginx", "apache", "iis", "tomcat", "jetty", "php")):
        findings.append({
            "id": "server_banner_disclosure",
            "title": "Server software disclosed",
            "severity": "low",
            "description": f"Server header reveals software: '{server}' — aids attacker reconnaissance.",
            "recommendation": "Minimize or genericize the Server header (e.g. 'server: web').",
        })
    powered = headers.get("x-powered-by")
    if powered:
        findings.append({
            "id": "x_powered_by_disclosure",
            "title": "Technology stack disclosed (X-Powered-By)",
            "severity": "low",
            "description": f"X-Powered-By reveals: '{powered}'.",
            "recommendation": "Remove the X-Powered-By header.",
        })

    # --- TLS certificate ---
    cert_info: dict | None = None
    if is_https:
        try:
            ctx = ssl.create_default_context()
            with socket_ctx(host, parsed.port or 443, ctx) as sock:
                der = sock.getpeercert(binary_form=True)
                cert = sock.getpeercert()
            not_after = cert.get("notAfter")
            expires = ssl.cert_time_to_seconds(not_after) if not_after else None
            now = datetime.utcnow()
            days_left = (datetime.utcfromtimestamp(expires) - now).days if expires else None
            cert_info = {"subject": cert.get("subject"), "issuer": cert.get("issuer"),
                         "not_after": not_after, "days_remaining": days_left}
            if days_left is not None:
                if days_left < 0:
                    findings.append({
                        "id": "tls_cert_expired",
                        "title": "TLS certificate EXPIRED",
                        "severity": "critical",
                        "description": f"Certificate expired {-days_left} days ago.",
                        "recommendation": "Renew the TLS certificate immediately.",
                    })
                elif days_left < 30:
                    findings.append({
                        "id": "tls_cert_expiring",
                        "title": "TLS certificate expiring soon",
                        "severity": "medium",
                        "description": f"Certificate expires in {days_left} days.",
                        "recommendation": "Plan certificate renewal.",
                    })
                if cert.get("subject"):
                    cn_ok = any("commonName" in entry and host in str(entry) for entry in cert.get("subject", []))
                    if not cn_ok:
                        findings.append({
                            "id": "tls_cert_mismatch",
                            "title": "Possible certificate hostname mismatch",
                            "severity": "high",
                            "description": "Certificate subject does not appear to cover the requested hostname.",
                            "recommendation": "Issue a certificate covering the assessed hostname.",
                        })
        except Exception as e:  # noqa: BLE001
            findings.append({
                "id": "tls_check_failed",
                "title": "TLS certificate could not be validated",
                "severity": "medium",
                "description": f"Certificate retrieval failed: {e.__class__.__name__}",
                "recommendation": "Verify TLS configuration on the target.",
            })
    else:
        findings.append({
            "id": "no_https",
            "title": "Target served over plain HTTP",
            "severity": "high",
            "description": "The endpoint does not use TLS — traffic is readable and modifiable in transit.",
            "recommendation": "Serve over HTTPS and redirect HTTP → HTTPS.",
        })

    # --- cookie security ---
    for name, morsel in response.cookies.items():
        flags = {
            "HttpOnly": "httponly" in morsel._rest.keys() if hasattr(morsel, "_rest") else False,
            "Secure": bool(morsel.secure),
            "SameSite": getattr(morsel, "same_site", None) or morsel._rest.get("SameSite"),
        }
        cookie_issues = []
        if not flags["Secure"]:
            cookie_issues.append("Secure")
        if not flags["HttpOnly"]:
            cookie_issues.append("HttpOnly")
        if not flags["SameSite"]:
            cookie_issues.append("SameSite")
        if cookie_issues:
            findings.append({
                "id": f"cookie_flags_{name[:40]}",
                "title": f"Cookie '{name}' missing security attributes",
                "severity": "medium",
                "description": f"Missing: {', '.join(cookie_issues)}.",
                "recommendation": "Set Secure, HttpOnly and SameSite attributes on session cookies.",
            })

    # --- dangerous methods ---
    try:
        async with httpx.AsyncClient(timeout=10.0, verify=False) as client:
            options = await client.options(url)
        allow = options.headers.get("allow") or options.headers.get("accept-patch") or ""
        dangerous = [m for m in ("TRACE", "TRACK", "PUT", "DELETE") if m in allow.upper()]
        if dangerous:
            findings.append({
                "id": "dangerous_methods",
                "title": f"Potentially dangerous HTTP methods enabled: {', '.join(dangerous)}",
                "severity": "medium",
                "description": f"Allow header: {allow}",
                "recommendation": "Disable unneeded HTTP methods at the web server / proxy.",
            })
    except httpx.HTTPError:
        pass

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: severity_order.get(f["severity"], 5))

    return {
        "url": url,
        "reachable": True,
        "status_code": response.status_code,
        "http_version": str(getattr(response, "http_version", "1.1")),
        "title": _extract_title(response.text),
        "tls": cert_info,
        "headers_observed": list(response.headers.keys()),
        "findings": findings,
        "summary": {
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "low": sum(1 for f in findings if f["severity"] == "low"),
        },
    }


class socket_ctx:
    """Small context helper for a TLS socket (used by certificate checks)."""

    def __init__(self, host: str, port: int, ctx: ssl.SSLContext):
        self.host, self.port, self.ctx = host, port, ctx

    def __enter__(self):
        import socket as _s
        raw = _s.create_connection((self.host, self.port), timeout=10)
        self.sock = self.ctx.wrap_socket(raw, server_hostname=self.host)
        return self.sock

    def __exit__(self, *exc):
        try:
            self.sock.close()
        except Exception:
            pass
        return False


def _extract_title(html: str) -> str | None:
    import re
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return m.group(1).strip()[:120] if m else None
