# SentinelX API Reference

Base URL: `http://localhost:8000` — interactive docs at `/docs` (Swagger) and `/redoc`.
All endpoints except `/api/auth/*` require `Authorization: Bearer <access_token>`.

Status codes: `200` OK · `201` created · `204` no content · `400/404` client error · `401` unauthenticated/invalid token · `403` role/target not permitted · `422` validation error (detail array) · `429` upstream rate limit passthrough.

---

## Authentication — `/api/auth`

### POST /api/auth/login
```json
{ "email": "admin@sentinelx.io", "password": "…" }
```
Response 200:
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs…",
  "refresh_token": "eyJhbGciOiJIUzI1NiIs…",
  "token_type": "bearer",
  "user": { "id": 1, "name": "SOC Administrator", "email": "admin@sentinelx.io",
            "role": "administrator", "is_active": true, "created_at": "2026-12-31T10:00:00" }
}
```
401 on wrong credentials (also audited as `login_failed`).

### POST /api/auth/register — public
```json
{ "name": "Alex Security", "email": "alex@sentinelx.io",
  "password": "Passw0rd!123", "confirm_password": "Passw0rd!123" }
```
→ 201 `{ "id": 7, "role": "viewer", … }` (self-registration is read-only by design; 409 if email exists; 422 on weak password/mismatch).

### POST /api/auth/refresh — `{ "refresh_token": "…" }` → new token pair (401 if token type wrong).

### GET /api/auth/me · POST /api/auth/logout · POST /api/auth/change-password `{"current_password","new_password"}`

### Admin: GET /api/auth/users · PATCH /api/auth/users/{id}/role `{"role":"soc_analyst"}` · PATCH /api/auth/users/{id}/status

---

## Dashboard — `/api/dashboard` (all roles)

| Endpoint | Purpose |
|---|---|
| GET `/stats?window=24` | All headline KPIs (assets, alerts, incidents, failed logins, suspicious IPs) — DB-computed |
| GET `/events-timeline?hours=24` | Hourly buckets stacked by severity band |
| GET `/severity-distribution?hours=24` | `[{severity, count}]` |
| GET `/failed-auth?hours=24` | Timeline + top offending source IPs |
| GET `/alert-activity?hours=48` | Alerts per hour by severity |
| GET `/recent-incidents?limit=8` | Latest incident summaries |
| GET `/system-status` | Monitored assets + health |
| GET `/activity-feed?limit=30` | Live SOC feed (events with investigation status) |
| GET `/analyst-activity` · GET `/automation-status` | Audit + workflow recaps |

---

## Log Monitoring — `/api/events`

**GET /api/events** — search, filter, sort, paginate:
```
GET /api/events?q=admin&severity=medium&category=authentication
    &source=srv-web-01&start=2026-12-30T00:00:00&end=2026-12-31T00:00:00
    &page=1&page_size=25&order_by=timestamp&order_dir=desc
```
```json
{ "items": [ { "id": 412, "source": "srv-web-01", "source_ip": "203.0.113.5",
    "event_type": "auth_failed", "category": "authentication", "severity": "medium",
    "description": "Failed password for invalid user 'admin' from 203.0.113.5",
    "investigation": "unassigned", "timestamp": "2026-12-30T09:14:22" } ],
  "total": 99, "page": 1, "page_size": 25 }
```

**GET /api/events/facets** — distinct severities/categories/sources/types for filter dropdowns.

**POST /api/events/ingest** (analyst+):
```json
{ "source": "srv-web-01", "log_type": "linux_auth",
  "content": "Dec 30 09:14:22 srv-web-01 sshd[2431]: Failed password for invalid user admin from 203.0.113.5 port 44212 ssh2" }
```
→ 201 `{ "ingested": 16, "by_severity": {"medium": 12, "info": 2, …} }`

**PATCH /api/events/{id}/investigation** (analyst+) — `{"investigation": "reviewing|cleared|unassigned"}`

---

## Detection — `/api/detection`

- **GET /rules** — rule catalog with effective thresholds + disclaimer.
- **POST /run?window_minutes=1440** (analyst+) — evaluates all rules; returns `{findings, new_alerts, new_incidents}`; persists Alerts and auto-creates Incidents for critical/high.
- **GET /alerts?status=open&severity=high&q=…&page=1** — alert queue.
- **PATCH /alerts/{id}** `{"status":"acknowledged"|"resolved"}`

---

## File Integrity — `/api/fim`

- **GET /config** · **PUT /config** (engineer+) `{"directories": ["/etc/nginx"]}`
- **POST /baseline** (engineer+) → `{"baseline_files": 128, "directory_count": 1}`
- **POST /verify** (any role) → `{"modified":1,"created":1,"deleted":0,"restored":0,"unchanged":126,"recent_changes":[…]}`
- **GET /records?change_type=modified&page=1** · **GET /stats**

---

## Incidents — `/api/incidents**

- **GET /** `?status=investigating&severity=high&q=&assigned=&page=1`
- **POST /** `{"title","severity","description","source","assigned_to"}` → `INC-0007`
- **GET /{id}** — full detail incl. notes + evidence
- **PATCH /{id}** — any of title/description/severity/status/assigned_to (all changes audited)
- **POST /{id}/notes** `{"content"}` · **POST /{id}/evidence** `{"kind":"alert","ref":"42","description":"…","payload":{…}}`
- **DELETE /{id}**

Status lifecycle: `new → investigating → contained → resolved → closed`.

---

## Red Team — `/api/redteam` (engineer+; target allowlist enforced)

- **GET /targets** — authorized targets + nmap availability.
- **POST /recon** `{"target":"your-domain.com"}` → DNS records, IPs, reverse DNS, HTTP response, technologies.
- **POST /scan** `{"target":"127.0.0.1","ports":"22,80,443","timeout":2}` → scanner used, open ports with service/version, persisted in history.
- **GET /scans?limit=20** — history.
- **POST /websec** `{"target":"your-domain.com","use_https":true}` → findings (severity, description, recommendation), TLS certificate info, cookie flags, summary counts.

Unauthorized target → **403** `"Target is not in the authorized targets list…"` + audit entry `unauthorized_scan_attempt`.

---

## Threat Intelligence — `/api/intel`

- **GET /status** — real integration status per provider.
- **POST /lookup** (analyst+) `{"value":"203.0.113.5","note":"context"}`:
```json
{
  "indicator": { "id": 9, "indicator": "203.0.113.5", "indicator_type": "ipv4",
                 "reputation": "suspicious (local)", "risk_score": 56.0,
                 "source": "local-analysis" },
  "virustotal": { "status": "not_configured", "message": "VIRUSTOTAL_API_KEY not configured…" },
  "abuseipdb":  { "status": "not_configured", "message": "…" },
  "local_risk": { "risk_score": 56.0, "reputation": "suspicious",
                  "signals": ["8 failed-auth events observed locally"], "method": "…" },
  "overall_reputation": "suspicious (local)",
  "sources_note": "Provider data is verbatim third-party intelligence…"
}
```
With keys configured, `virustotal.status` becomes `"ok"` with detection stats, and `abuseipdb` returns `abuse_confidence_score`, report counts, usage type, Tor flag.
- **GET /indicators** `?q=&indicator_type=ipv4&reputation=malicious&page=1`
- **GET /indicators/{id}** — with investigation history
- **POST /indicators/{id}/investigation** `{"verdict":"malicious","confidence":"high","notes":"…"}`

---

## Automation — `/api/automation`

- **GET /** — 7-task catalog with configs and min roles.
- **POST /{key}/run** — e.g. `/failed_login_analyzer/run` → `{status:"success", execution_time:0.42, result:{output:{…}}}`; errors captured in `error`.
- **GET /{key}/history?limit=20** · **GET /history/all?status=success&page=1**
- **PUT /{key}/config** (engineer+) — merge task config.

---

## Reports — `/api/reports`

- **POST /generate** (analyst+) `{"report_type":"soc_activity","format":"pdf","days":30,"title":null}`
  → `{"id":12,"format":"pdf","file_name":"sentinelx_soc_activity_….pdf",…}`
- **GET /** — list; **GET /{id}/download** — streams PDF/CSV/JSON with `Content-Disposition: attachment` (audited).

---

## Admin — `/api/admin` (administrator)

- **GET /audit-logs** `?q=&action=detection_run&user=&severity=&page=1` → audit trail + distinct action list.
- **GET /settings** — environment, authorized targets, thresholds, integration status (keys masked), nmap availability.
- **PUT /settings** `{"authorized_targets":"…","detection_thresholds":{"brute_force_threshold":8},"fim_directories":"…","virustotal_api_key":"…","abuseipdb_api_key":"…"}`

## Health — GET /api/health → `{"status":"ok"}`
