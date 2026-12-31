# SentinelX

**Unified Cybersecurity Intelligence & Operations Platform**

A full-stack security operations platform combining four disciplines in one professional console:

| Team | Capability |
|---|---|
| 🛡 **Blue Team** | Log monitoring & normalization, threat detection engine, file integrity monitoring, incident management |
| 🔴 **Red Team** | Authorized reconnaissance, network assessment (nmap), web security assessment |
| ⚙️ **Automation** | 7 predefined security workflows with execution history + background scheduler (periodic detection & FIM sweeps, runtime-toggleable) |
| 🔍 **Threat Intelligence** | Indicator investigation via VirusTotal / AbuseIPDB + locally generated risk assessment |

---

## Screenshots

| | |
|---|---|
| ![SOC Command Center](docs/screenshots/dashboard.png) | ![Threat Detection](docs/screenshots/detection.png) |
| ![Threat Intelligence](docs/screenshots/threat-intel.png) | ![Sign in](docs/screenshots/login.png) |

**SOC Command Center** — KPIs, event timeline, severity distribution, live activity feed (auto-refresh); **Threat Detection** — rule catalog, alert queue with ack/resolve workflow; **Threat Intelligence** — integration status, indicator registry with reputation and risk scores.

## Architecture

```
┌────────────────────────────┐        ┌──────────────────────────────┐
│  React + TypeScript SPA     │  HTTP  │  FastAPI backend              │
│  (Vite / Tailwind /        │ ─────▶ │  JWT auth • RBAC • audit log  │
│   Recharts / lucide)       │  JSON  │  SQLAlchemy ORM (SQLite → PG) │
└────────────────────────────┘        └──────────┬───────────────────┘
                                                 │
              ┌──────────────┬──────────────┬────┴─────────┬───────────────┐
              ▼              ▼              ▼              ▼               ▼
        Log ingestion   Detection      FIM baseline   Red Team       Threat Intel
        (Linux auth /   engine (8     & verify       (authorized   (VirusTotal /
         Windows        rules)        (SHA-256)      targets only)  AbuseIPDB /
         event logs)                                               local heuristics)
```

See `docs/architecture.md` for details.

## Quick Start

### 1. Backend

```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r ../requirements.txt
cp ../.env.example .env                              # then edit values
uvicorn app.main:app --reload --port 8000
```

The initial administrator is created on first startup from `ADMIN_EMAIL` /
`ADMIN_PASSWORD` in `.env` (defaults: `admin@sentinelx.io` /
`ChangeMeImmediately!` — change them immediately).

### 2. Frontend

```bash
cd frontend
npm install
npm run dev            # dev server on http://localhost:5173 (proxies API)
```

Production build (served by FastAPI itself):

```bash
cd frontend && npm run build
cd ../backend && uvicorn app.main:app --port 8000
# open http://localhost:8000
```

### 3. Optional demonstration data

```bash
cd backend
python -m app.seed    # clearly-labelled SIMULATED data for evaluation
```

### Docker

```bash
docker compose up --build
```

## Integrations

| Integration | Setup |
|---|---|
| VirusTotal | Set `VIRUSTOTAL_API_KEY` in `.env` (or Settings page as admin) |
| AbuseIPDB | Set `ABUSEIPDB_API_KEY` in `.env` (or Settings page as admin) |
| Nmap | Install `nmap` on the host — detected automatically; otherwise the built-in TCP connect scanner is used and results are labelled accordingly |

**Honesty guarantees:** unconfigured integrations report their real status —
the platform never fabricates intelligence results. Demonstration data is
explicitly labelled `SIMULATED`.

## Roles

| Role | Permissions |
|---|---|
| Administrator | Full platform management, settings, user/role administration |
| SOC Analyst | Monitoring, log ingestion, incident investigation, threat intelligence |
| Security Engineer | Everything above + security assessment (Red Team) + automation config |
| Viewer | Read-only dashboard access |

Permissions are enforced by the backend on every endpoint — not just hidden in the UI.

## Safety guardrails

- Red Team functionality is **restricted to explicitly authorized targets** (admin-managed list). Scans of anything else are rejected with 403 and audited.
- Detection rules surface *indicators of suspicious activity* — the platform never claims definitive attack attribution.
- Automation runs only predefined, validated operations — no arbitrary shell execution from user input.

## Testing

```bash
cd backend
pytest tests/ -v       # 39 tests: auth, RBAC, log pipeline, detection (12 rules), FIM,
                       # incidents, red-team guards, intel, automation, reports
```

## Documentation

- `docs/architecture.md` — system architecture & data flow
- `docs/security.md` — security controls & threat model
- `docs/api.md` — full API reference with examples
- `docs/detection-rules.md` — detection logic, thresholds, limitations
- `docs/setup.md` — installation, configuration, integrations

## Tech Stack

**Backend** — Python 3.11+, FastAPI, Pydantic v2, SQLAlchemy 2.0, JWT (PyJWT), bcrypt, httpx, reportlab, dnspython
**Frontend** — React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide React, React Router 6
**Database** — SQLite (dev) with a PostgreSQL-ready SQLAlchemy architecture

## Project Structure

```
sentinelx/
├── backend/
│   ├── app/
│   │   ├── main.py            # FastAPI factory, startup, SPA serving
│   │   ├── config.py          # settings (env-driven)
│   │   ├── models.py          # 13 ORM models
│   │   ├── auth.py            # JWT, bcrypt, RBAC
│   │   ├── seed.py            # SIMULATED demo data
│   │   ├── routers/           # 11 API routers (65+ endpoints)
│   │   ├── services/          # logparser, detection_engine, fim, scanner,
│   │   │                      # websec, recon, threat_intel, automations, reports
│   │   └── monitoring/       # Linux auth + Windows event collectors
│   ├── migrations/            # lightweight SQL migration runner
│   └── tests/                 # pytest suite (39 tests)
├── frontend/
│   └── src/
│       ├── components/        # design system, layout, charts
│       ├── pages/             # 16 routes across 6 modules
│       └── api/               # typed API client
├── docs/                      # architecture, security, api, detection, setup
├── Dockerfile / docker-compose.yml
└── .env.example
```

## License

Provided as a cybersecurity portfolio project. All assessment functionality is
intended exclusively for use against **systems you own or are explicitly
authorized to test**.
