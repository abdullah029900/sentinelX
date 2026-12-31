# SentinelX Architecture

## System overview

```
                      ┌───────────────────────────────────────────┐
                      │  Browser (analyst workstation)            │
                      │  React 18 SPA — Vite bundle, dark SOC UI  │
                      └───────────────┬───────────────────────────┘
                                      │ HTTPS/JSON + JWT Bearer
                      ┌───────────────▼───────────────────────────┐
                      │  FastAPI application (backend/app)         │
                      │  ┌────────────┐  ┌──────────────────────┐  │
                      │  │ CORS + SPA │  │ 11 routers, 65+       │  │
                      │  │ serving    │  │ endpoints             │  │
                      │  └────────────┘  └──────────┬───────────┘  │
                      │        auth.py (JWT, RBAC)  │ audit.py     │
                      │  ┌───────────────────────────▼──────────┐  │
                      │  │ services/ (business logic)           │  │
                      │  │ logparser · detection_engine · fim    │  │
                      │  │ scanner · websec · recon · threat_    │  │
                      │  │ intel · automations · report_service  │  │
                      │  └───────────────────────────────────────┘  │
                      │        SQLAlchemy 2.0 ORM (13 models)       │
                      └───────────────┬───────────────────────────┘
                                      │  SQLite (dev) / PostgreSQL-ready
                              ┌───────▼────────┐
                              │  sentinelx.db   │
                              └─────────────────┘

  External (all optional, never fabricated):
    VirusTotal API ─── threat_intel.py ─── AbuseIPDB API
    nmap binary   ──── scanner.py (falls back to built-in TCP scan)
    DNS resolver  ──── recon_service.py (dnspython)
```

## Module data flow

### 1. Log Monitoring pipeline (Blue Team)
```
raw logs (agent paste / collectors)
        │ POST /api/events/ingest
        ▼
  logparser.normalize()          Linux auth · Windows event · syslog · JSON
        │  classify event_type / category / severity / source_ip
        ▼
 SecurityEvents table ──► /api/events (search, filter, sort, triage)
        │                       │
        │ run_all_rules()       │
        ▼                       ▼
 detection_engine ──► Alerts (+ auto Incidents for critical/high)
        │
        └──► dashboard aggregation endpoints (all statistics DB-computed)
```

### 2. File Integrity Monitoring
```
FimWatchRequest (admin/engineer) ─► AppSetting fim_directories
POST /api/fim/baseline           ─► SHA-256 of every file → baseline records
POST /api/fim/verify             ─► diff vs latest records →
                                     modified / created / deleted / restored
                                   + SecurityEvents (category file_integrity)
```

### 3. Red Team (authorization-guarded)
```
ScanRequest / ReconRequest / WebSecRequest
        │ is_target_authorized()?  ◄── AppSetting authorized_targets
        │           │ no → 403 + audited "unauthorized_scan_attempt"
        │           ▼ yes
        │   recon (DNS, HTTP, tech)      → ReconResult
        │   scanner (nmap XML | builtin) → NetworkScan row + result JSON
        │   websec (headers/TLS/cookies) → findings + severity + advice
        ▼
    NetworkScan / results → reportable + audited
```

### 4. Threat Intelligence
```
IndicatorRequest (ipv4 | domain | url | hash)
        ├─► virustotal_lookup()   (verbatim provider payload | real status)
        ├─► abuseipdb_lookup()     (verbatim provider payload | real status)
        ├─► local_risk_assessment()  (heuristic from OUR events, labelled)
        ▼
 ThreatIndicators (+ IntelInvestigation for analyst verdicts)
        │
        └─► suspicious_ip_analyzer automation writes local-analysis rows
```

### 5. Automation
```
AutomationTask registry (7 seeded workflows)
POST /api/automation/{key}/run
        │ role check vs task.min_role
        ▼
 automations.execute(db, key, config)   ← predefined functions ONLY
        │ structured result dict
        ▼
 AutomationRun (status, duration, result/error) → history + Output viewer
```

### 6. Reporting
```
ReportRequest {type, format, days}
        ▼
 report_service._collect()  → SQL over the relevant tables
        ├─ PDF: reportlab branded layout → generated_reports/*.pdf
        ├─ CSV: inline text content
        └─ JSON: structured payload
 Report row + audited download endpoint (Content-Disposition attachment)
```

## Database schema (13 tables)

| Table | Purpose | Key relations |
|---|---|---|
| users | accounts, roles, active flag | audit_logs.user_id |
| security_events | normalized event stream | alerts.event_id |
| alerts | rule firings, open→ack→resolved | alerts.event_id → security_events |
| incidents (+ notes, evidence) | incident lifecycle | incidents.assigned_to → users |
| monitored_assets | fleet inventory & status | — |
| file_integrity_records | baseline + change history | event_id nullable |
| threat_indicators | investigated indicators | intel_investigations.indicator_id |
| intel_investigations | analyst verdicts & notes | → threat_indicators |
| automation_tasks / automation_runs | workflow catalog & executions | runs.task_id → tasks |
| reports | generated artifacts (inline or file) | — |
| audit_logs | every security-relevant action | audit_logs.user_id → users |
| app_settings | runtime overrides (targets, thresholds, keys) | — |
| network_scans | red team scan history | — |
| schema_migrations | applied migration versions | — |

Indexes cover the hot paths: events (severity, event_type, timestamp composite), alerts (severity, status), incidents (status, severity, updated_at), audit (timestamp+action).

## Frontend structure

```
src/
├── api/         client.ts (fetch wrapper, token refresh, downloads), types.ts
├── context/     AuthContext (login/register/logout/can), ToastContext
├── components/
│   ├── ui/      primitives.tsx (Button, Input, Card, Modal, badges, states)
│   │            DataTable.tsx (sort, pagination, loading, empty)
│   ├── layout/  Layout.tsx (sidebar nav sections, topbar, notifications)
│   └── charts/  Charts.tsx (Recharts: timeline, pie, bars)
└── pages/       18 routes: auth (2), main (2), blue team (4), red team (3),
                 intel (2), automation (2), management (3)
```

Design tokens live in `tailwind.config.js` (bg #080D16, accent #00E5FF, …)
and typography is Inter + JetBrains Mono via @fontsource.

## Security-relevant design decisions

1. **RBAC enforced server-side** — every route declares `Depends(require_role(...))`; the frontend `can()` matrix only mirrors it for UX.
2. **Authorization boundary for Red Team** — `is_target_authorized()` is the single gate; rejections are audited at `critical` severity.
3. **No fabricated intelligence** — provider lookups return their literal API status; local heuristics are labelled separately.
4. **No arbitrary execution** — automations are a fixed registry of Python functions; user input only ever reaches validated config fields.
5. **Audit-everything** — audit.py is called from every mutating router; audit log viewing itself requires admin.
