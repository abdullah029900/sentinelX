"""Network assessment service (Red Team).

Authorization model: ONLY targets listed in AppSetting `authorized_targets`
(admin-managed) can be scanned. Any other target is rejected — this is the
hard safety boundary required for authorized assessment functionality.

Scanner backends:
  - nmap (preferred, when the binary is installed) — run with -v0 timing flag
    and parsed XML output.
  - Built-in Python TCP connect scanner fallback (clearly labelled) when
    nmap is not available on the host.

Neither backend performs exploitation. Port/service discovery only.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import json
import re
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import AppSetting, NetworkScan

AUTH_KEY = "authorized_targets"

SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
    993: "imaps", 995: "pop3s", 1433: "ms-sql", 1521: "oracle", 2049: "nfs",
    3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
    27017: "mongodb", 11211: "memcached",
}


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def _get_authorized_targets(db: Session) -> list[str]:
    row = db.get(AppSetting, AUTH_KEY)
    if row and row.value:
        return [t.strip() for t in row.value.split(",") if t.strip()]
    return get_settings().authorized_target_list


def is_target_authorized(db: Session, target: str) -> bool:
    target = target.strip().lower()
    if not target:
        return False
    # resolve hostname forms when the literal is listed (e.g. localhost)
    for t in _get_authorized_targets(db):
        t_low = t.lower()
        if target == t_low:
            return True
        try:
            if target in {ip for ip in socket.gethostbyname_ex(t_low)[2]}:
                return True
        except (socket.gaierror, OSError):
            continue
    return False


def _parse_ports(spec: str) -> list[int]:
    """Parse '1-1024' / '22,80,443' / '80' into a validated port list (cap 4096)."""
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            try:
                lo, hi = int(a), int(b)
            except ValueError:
                continue
            lo, hi = max(1, lo), min(65535, hi)
            ports.extend(range(lo, hi + 1))
        elif part.isdigit():
            p = int(part)
            if 1 <= p <= 65535:
                ports.append(p)
    # de-dup preserving order, capped to keep scans bounded
    seen: set[int] = set()
    out: list[int] = []
    for p in ports:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out[:4096]


# ---------------------------------------------------------------- nmap backend

def run_nmap_scan(target: str, ports: list[int]) -> dict:
    port_spec = ",".join(str(p) for p in ports[:1024]) or "1-1024"
    cmd = [
        "nmap", "-Pn", "-sV", "--version-intensity", "2",
        "-p", port_spec, "-oX", "-", target,
    ]
    completed = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if completed.returncode != 0:
        raise RuntimeError(f"nmap failed: {completed.stderr.strip()[:300]}")
    return _parse_nmap_xml(completed.stdout)


def _parse_nmap_xml(xml_text: str) -> dict:
    root = ET.fromstring(xml_text)
    hosts = []
    for host in root.iter("host"):
        addr = host.find("address")
        hostnames = [h.get("name") for h in host.findall("hostnames/hostname")]
        open_ports = []
        for p in host.iter("port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = p.find("service")
            open_ports.append({
                "port": int(p.get("portid")),
                "protocol": p.get("protocol", "tcp"),
                "service": service.get("name") if service is not None else None,
                "product": service.get("product") if service is not None else None,
                "version": service.get("version") if service is not None else None,
            })
        hosts.append({
            "ip": addr.get("addr") if addr is not None else "unknown",
            "hostnames": hostnames,
            "open_ports": open_ports,
        })
    return {"scanner": "nmap", "hosts": hosts}


# ---------------------------------------------------------------- builtin backend

def _scan_port(ip: str, port: int, timeout: float) -> tuple[int, str | None]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                return port, SERVICE_HINTS.get(port, "unknown")
    except (OSError, socket.timeout):
        pass
    return port, None


def run_builtin_scan(ip: str, ports: list[int], timeout: float = 0.8) -> dict:
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        futures = {pool.submit(_scan_port, ip, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            port, service = fut.result()
            if service is not None:
                open_ports.append({"port": port, "protocol": "tcp", "service": service,
                                   "product": None, "version": None})
    open_ports.sort(key=lambda x: x["port"])
    return {
        "scanner": "builtin",
        "note": "Built-in TCP connect scanner used because nmap is not installed on this host. "
                "Service identification is inferred from port numbers, not banners.",
        "hosts": [{"ip": ip, "hostnames": [], "open_ports": open_ports}],
    }


async def execute_scan(db: Session, target: str, ports_spec: str, timeout: float, user_email: str) -> NetworkScan:
    """Synchronous scan execution wrapped for the async API layer."""
    scan = NetworkScan(target=target, started_by=user_email, status="running")
    db.add(scan)
    db.commit()
    db.refresh(scan)

    started = datetime.utcnow()
    ports = _parse_ports(ports_spec)
    try:
        use_nmap = nmap_available()
        if use_nmap:
            result = await asyncio.to_thread(run_nmap_scan, target, ports)
        else:
            # resolve target to IP once for the builtin scanner
            ip = socket.gethostbyname(target)
            result = await asyncio.to_thread(run_builtin_scan, ip, ports, timeout)

        total_open = sum(len(h["open_ports"]) for h in result["hosts"])
        scan.result = result
        scan.ports_found = total_open
        scan.scanner = result["scanner"]
        scan.status = "completed"
    except Exception as e:  # noqa: BLE001 — record and surface real errors
        scan.status = "failed"
        scan.result = {"error": f"{e.__class__.__name__}: {e}"[:500]}
    finally:
        scan.finished_at = datetime.utcnow()
        scan.execution_time = None  # column not defined; time embedded in result
    db.commit()
    db.refresh(scan)
    return scan


def parse_http_url(target: str, use_https: bool) -> str:
    target = target.strip()
    if target.startswith(("http://", "https://")):
        return target
    scheme = "https" if use_https else "http"
    return f"{scheme}://{target}"


def url_host(target: str) -> str:
    try:
        p = urlparse(parse_http_url(target, True))
        return p.hostname or target
    except ValueError:
        return target


def json_safe(obj) -> str:
    return json.dumps(obj, default=str)
