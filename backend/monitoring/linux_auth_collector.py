#!/usr/bin/env python3
"""SentinelX monitoring agent — Linux authentication log collector.

Reads REAL Linux authentication logs (default: /var/log/auth.log — configurable)
and ships new lines to the SentinelX ingestion API. Lines already collected are
tracked via an offset file so each run only sends new data.

Usage:
  python3 linux_auth_collector.py [--log-file /var/log/auth.log] \
      [--api http://127.0.0.1:8000] [--email admin@sentinelx.io] \
      [--password 'your-password'] [--source srv01]

The credentials authenticate to the API like any client; collectors should use
a dedicated SOC analyst/service account in production.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

STATE_FILE = Path("/tmp/sentinelx_linux_collector.offset.json")


def login(base: str, email: str, password: str) -> str:
    body = json.dumps({"email": email, "password": password}).encode()
    req = urllib.request.Request(f"{base}/api/auth/login", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read())
    return data["access_token"]


def ingest(base: str, token: str, source: str, content: str) -> dict:
    body = json.dumps({"source": source, "log_type": "linux_auth", "content": content}).encode()
    req = urllib.request.Request(f"{base}/api/events/ingest", data=body, headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read())


def load_offset() -> int:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())["offset"]
        except (json.JSONDecodeError, KeyError):
            return 0
    return 0


def save_offset(offset: int) -> None:
    STATE_FILE.write_text(json.dumps({"offset": offset}))


def main() -> int:
    parser = argparse.ArgumentParser(description="SentinelX Linux auth-log collector")
    parser.add_argument("--log-file", default="/var/log/auth.log")
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--source", default=Path("/etc/hostname").read_text().strip()
                         if Path("/etc/hostname").exists() else "linux-host")
    parser.add_argument("--batch", type=int, default=500)
    parser.add_argument("--loop", type=int, default=0,
                        help="run continuously, sleeping N seconds between polls (0 = once)")
    args = parser.parse_args()

    log_path = Path(args.log_file)
    while True:
        if not log_path.exists() or not log_path.is_file():
            print(f"[collector] log file not readable: {log_path}", file=sys.stderr)
            if not args.loop:
                return 1
            time.sleep(args.loop)
            continue

        offset = load_offset()
        size = log_path.stat().st_size
        if size < offset:  # rotation: reset
            offset = 0
            save_offset(0)

        if size > offset:
            with log_path.open("rb") as fh:
                fh.seek(offset)
                chunk = fh.read(min(size - offset, 2_000_000)).decode(errors="replace")
            try:
                token = login(args.api, args.email, args.password)
                result = ingest(args.api, token, args.source, chunk)
                print(f"[collector] ingested {result.get('ingested', 0)} events from {args.source}")
                save_offset(size)
            except Exception as e:  # noqa: BLE001
                print(f"[collector] ingestion failed: {e}", file=sys.stderr)
                if not args.loop:
                    return 1
        else:
            print("[collector] no new data")

        if not args.loop:
            return 0
        time.sleep(args.loop)


if __name__ == "__main__":
    sys.exit(main())
