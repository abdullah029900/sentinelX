#!/usr/bin/env python3
"""SentinelX monitoring agent — Windows Event Log reader.

On Windows hosts, reads the Security event channel via PowerShell
`Get-WinEvent` and ships normalized text lines to the SentinelX ingestion API.
Runs on Windows only (no-op elsewhere); intended for authorized enterprise
deployment where the service account has Security log read rights.

Usage (on Windows):
  python windows_event_reader.py --email admin@sentinelx.io \
      --password '...' --api http://sentinelx-host:8000 --source win-dc01

Events collected: 4624, 4625, 4672, 4720, 4726, 4728, 4732, 4688, 1102, 7045.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

STATE_FILE = Path("/tmp/sentinelx_windows_collector.offset.json")

PS_QUERY = (
    "Get-WinEvent -FilterHashtable @{LogName='Security'; "
    "Id=@(4624,4625,4672,4720,4726,4728,4732,4688,1102,7045)} -MaxEvents 500 | "
    "ForEach-Object { \"{0} {1} Security {2} {3}\" -f "
    "$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), "
    "([net.dns]::GetHostName()), $_.Id, "
    "($_.Message -replace \"`r`n\", ' ' -replace ' +', ' ')[0..200] -join '' }"
)


def login(base: str, email: str, password: str) -> str:
    body = json.dumps({"email": email, "password": password}).encode()
    req = urllib.request.Request(f"{base}/api/auth/login", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read())["access_token"]


def read_events() -> list[str]:
    completed = subprocess.run(
        ["powershell", "-NoProfile", "-Command", PS_QUERY],
        capture_output=True, text=True, timeout=120,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"PowerShell failed: {completed.stderr[:300]}")
    return [l.strip() for l in completed.stdout.splitlines() if l.strip()]


def main() -> int:
    if sys.platform != "win32":
        print("[collector] Windows-only collector; use linux_auth_collector.py on Linux.")
        return 0
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--source", default="windows-host")
    args = parser.parse_args()

    lines = read_events()
    known: set[str] = set()
    if STATE_FILE.exists():
        known = set(json.loads(STATE_FILE.read_text()).get("seen", []))
    fresh = [l for l in lines if l not in known]
    if not fresh:
        print("[collector] no new events")
        return 0

    token = login(args.api, args.email, args.password)
    body = json.dumps({"source": args.source, "log_type": "windows_event",
                       "content": "\n".join(fresh)}).encode()
    req = urllib.request.Request(f"{args.api}/api/events/ingest", data=body, headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        result = json.loads(resp.read())
    print(f"[collector] ingested {result.get('ingested', 0)} windows events")
    STATE_FILE.write_text(json.dumps({"seen": lines[-200:]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
