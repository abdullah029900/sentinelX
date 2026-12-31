# SentinelX — Installation & Configuration Guide

## 1. Prerequisites

- Python **3.11+** (tested on 3.12)
- Node.js **18+** (tested on 22) with npm
- Optional: `nmap` on PATH for full service/version scanning (the platform falls back to a clearly-labelled built-in TCP connect scanner when absent)
- Optional: SQLite ships with Python — no install needed for development

## 2. Backend setup

```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r ../requirements.txt
cp ../.env.example .env
```

Edit `.env` (at minimum change `SECRET_KEY` and `ADMIN_PASSWORD`):

| Variable | Purpose | Default |
|---|---|---|
| SECRET_KEY | JWT signing — use a long random string | dev-insecure… (must change) |
| ADMIN_EMAIL / ADMIN_PASSWORD | first administrator created at startup | admin@sentinelx.io / ChangeMeImmediately! |
| DATABASE_URL | SQLite dev default; `postgresql+psycopg2://…` for production | sqlite:///./sentinelx.db |
| ACCESS_TOKEN_EXPIRE_MINUTES | access token lifetime | 60 |
| VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY | threat intel integrations (optional) | empty |
| AUTHORIZED_TARGETS | comma-separated IPs/hosts Red Team may assess | 127.0.0.1,localhost |
| BRUTE_FORCE_* , FAILED_LOGIN_* | detection thresholds | see docs/detection-rules.md |
| FIM_DIRECTORIES | default FIM watch paths (semicolon/comma-separated) | empty |
| SCHEDULER_ENABLED | background detection/FIM sweeps (runtime-toggleable by admins) | true |
| DETECTION_INTERVAL_MINUTES / FIM_VERIFY_INTERVAL_MINUTES | scheduler sweep intervals | 15 / 60 |

Run migrations & start:

```bash
python migrations/migrate.py        # no-op on a fresh DB (create_all handles it)
uvicorn app.main:app --reload --port 8000
```

API docs: `http://localhost:8000/docs`.

## 3. Frontend setup

Development (Vite dev server with API proxy):

```bash
cd frontend
npm install
npm run dev          # http://localhost:5173 → proxies /api to :8000
```

Production build (served by FastAPI itself):

```bash
cd frontend && npm run build      # emits frontend/dist
cd ../backend && uvicorn app.main:app --port 8000
# open http://localhost:8000
```

## 4. Docker deployment

```bash
cp .env.example .env    # edit values first — do NOT commit .env
docker compose up --build
# → http://localhost:8000 (healthcheck: GET /api/health)
```

The image is multi-stage (Node build → Python slim runtime with nmap), data persists in the `sentinelx_data` volume.

## 5. First-run checklist

1. Sign in with the seeded admin (`ADMIN_EMAIL` / `ADMIN_PASSWORD`).
2. **Change the admin password immediately** (Settings → Account Security).
3. Invite users via registration, then assign roles in Settings → User Management (self-registration starts at viewer).
4. Configure integrations (below) if desired.
5. (Optional) Load labelled demo data: `cd backend && python -c "import sys;sys.path.insert(0,'.');from app.seed import seed_simulated_data;seed_simulated_data()"`.
6. (Optional) Authorize real assessment targets in Settings → Authorized Assessment Targets.
7. Ingest real logs: paste in Log Monitoring, or deploy a collector (below).

## 6. Threat intelligence integrations

| Provider | Where to get a key | Where to set it |
|---|---|---|
| VirusTotal | https://www.virustotal.com/gui/my-api-key | `.env` `VIRUSTOTAL_API_KEY`, or Settings → Integrations (admin) — stored server-side, masked in UI |
| AbuseIPDB | https://www.abuseipdb.com/account/api | `.env` `ABUSEIPDB_API_KEY`, or Settings UI |

Unconfigured integrations return their **real** status (`not_configured`) with setup
hints — the platform never fabricates provider results. Verify status any time at
`GET /api/intel/status` or the Threat Intelligence Center page.

## 7. Log collectors

**Linux auth log collector** (ships `/var/log/auth.log` deltas with offset tracking):

```bash
cd backend/monitoring
python3 linux_auth_collector.py --email analyst@sentinelx.io --password '…' \
    --source $(hostname) --api http://127.0.0.1:8000 --loop 60
```

**Windows Security channel reader** (on Windows hosts):

```powershell
python windows_event_reader.py --email analyst@sentinelx.io --password '…' `
    --source WIN-DC01 --api http://sentinelx-host:8000
```

Use a dedicated SOC analyst/service account for collectors; every ingest is audited.
Manual paste ingestion is also available in the UI (Log Monitoring → Ingest Logs).

## 8. Tests

```bash
cd backend
pytest tests/ -v     # 31 tests: auth, RBAC, pipeline, detection, FIM,
                     # incidents, red-team guards, intel, automation, reports
```

The suite uses an isolated `test_sentinelx.db` — it never touches your real database.

## 9. Operational notes

- SQLite file lives at `backend/sentinelx.db`; back it up by copying while the server is stopped (or switch to PostgreSQL via `DATABASE_URL` — the schema is Postgres-compatible).
- Generated report PDFs go to `backend/generated_reports/` (git-ignored).
- Audit trail: everything an analyst or admin does of consequence is in Audit Logs (admin-only view).
- Keep `AUTHORIZED_TARGETS` as small as possible — it is the safety boundary for all Red Team functionality.
