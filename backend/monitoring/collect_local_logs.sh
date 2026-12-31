#!/usr/bin/env bash
# SentinelX monitoring agent — Linux authentication log collector (Bash).
#
# Ships new lines from a local auth log to the SentinelX ingestion API.
# Remembers the last shipped byte offset so repeated runs only send new data
# (and resets automatically when the log is rotated).
#
# Usage:
#   EMAIL=analyst@sentinelx.io PASSWORD='…' ./collect_local_logs.sh
#
# Environment variables (all optional except credentials):
#   API        SentinelX base URL        (default http://127.0.0.1:8000)
#   EMAIL      SOC analyst account       (required)
#   PASSWORD   account password          (required)
#   SOURCE     sensor name for events    (default: hostname)
#   LOG_FILE   log to tail               (default /var/log/auth.log)
#   STATE_FILE offset persistence file   (default /tmp/sentinelx_bash_collector.offset)
#
# The collector authenticates like any API client and every ingest is audited
# server-side. Use a dedicated SOC analyst/service account in production.
set -euo pipefail

API="${API:-http://127.0.0.1:8000}"
LOG_FILE="${LOG_FILE:-/var/log/auth.log}"
SOURCE="${SOURCE:-$(hostname)}"
STATE_FILE="${STATE_FILE:-/tmp/sentinelx_bash_collector.offset}"

if [ -z "${EMAIL:-}" ] || [ -z "${PASSWORD:-}" ]; then
  echo "error: EMAIL and PASSWORD must be set (SOC analyst account)" >&2
  echo "usage: EMAIL=analyst@sentinelx.io PASSWORD='…' $0" >&2
  exit 2
fi

[ -r "$LOG_FILE" ] || { echo "error: log file not readable: $LOG_FILE" >&2; exit 1; }

# --- authenticate -----------------------------------------------------------
TOKEN="$(
  curl -sf --max-time 20 -X POST "$API/api/auth/login" \
    -H 'Content-Type: application/json' \
    -d "$(printf '{"email":"%s","password":"%s"}' "$EMAIL" "$PASSWORD")" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
)" || { echo "error: authentication failed" >&2; exit 1; }

# --- offset bookkeeping -----------------------------------------------------
file_size() { stat -c%s "$LOG_FILE" 2>/dev/null || stat -f%z "$LOG_FILE"; }
SIZE="$(file_size)"
OFFSET=0
[ -f "$STATE_FILE" ] && OFFSET="$(cat "$STATE_FILE" 2>/dev/null || echo 0)"
# log rotated (shrunk) — start from the beginning of the new file
[ "$SIZE" -lt "$OFFSET" ] && OFFSET=0

if [ "$OFFSET" -ge "$SIZE" ]; then
  echo "no new log data ($LOG_FILE unchanged since last run)"
  exit 0
fi

# --- ship the new slice -----------------------------------------------------
# JSON-escape the payload through python so quotes/newlines are safe.
PAYLOAD="$(
  tail -c +$((OFFSET + 1)) "$LOG_FILE" | python3 -c '
import json, sys
content = sys.stdin.read()
print(json.dumps({"source": sys.argv[1], "log_type": "linux_auth", "content": content}))
' "$SOURCE"
)"

RESP="$(
  curl -s --max-time 60 -X POST "$API/api/events/ingest" \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "$PAYLOAD"
)"

INGESTED="$(printf '%s' "$RESP" | python3 -c 'import json,sys
try:
    print(json.load(sys.stdin).get("ingested", 0))
except Exception:
    print(-1)')"

if [ "$INGESTED" = "-1" ]; then
  echo "error: ingestion failed — response: $RESP" >&2
  exit 1
fi

echo "ingested $INGESTED event(s) from $SOURCE ($LOG_FILE)"
echo "$SIZE" > "$STATE_FILE"
