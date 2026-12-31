# SentinelX Security Controls

## Authentication

- **Password storage**: bcrypt (cost 12) via `hash_password` / `verify_password` (`app/auth.py`).
- **Password policy** (server-side, mirrored client-side): min 8 chars, upper + lower + digit; validated in `RegisterRequest` and on password change.
- **Tokens**: JWT HS256 issued by the platform (`iss= sentinelx`):
  - access token — 60 min default (`ACCESS_TOKEN_EXPIRE_MINUTES`)
  - refresh token — 7 days default; refresh endpoint rejects access tokens and vice versa (type claim enforced)
- **Session invalidation**: disabled/deleted users are rejected on every request (`get_current_user` re-loads the user row), so tokens cannot outlive their account.
- **Login failures** are audited (`login_failed`) with the attempted identity.

## Authorization (RBAC)

Roles, most → least privileged: `administrator`, `security_engineer`, `soc_analyst`, `viewer`.

Enforced **server-side on every endpoint** via `require_role(...)` dependency factories:

| Capability | administrator | security_engineer | soc_analyst | viewer |
|---|:-:|:-:|:-:|:-:|
| Dashboards / read APIs | ✓ | ✓ | ✓ | ✓ |
| Log ingestion | ✓ | ✓ | ✓ | ✗ |
| Detection runs, alert mgmt | ✓ | ✓ | ✓ | ✗ |
| Incident create/update/notes | ✓ | ✓ | ✓ | ✗ |
| Intel lookups & verdicts | ✓ | ✓ | ✓ | ✗ |
| Red Team (recon/scan/websec) | ✓ | ✓ | ✗ | ✗ |
| Automation run | ✓ | ✓ | ✓ | per-task min_role |
| Automation/FIM config | ✓ | ✓ | ✗ | ✗ |
| Report generation/download | ✓ | ✓ | ✓ | ✗ |
| Settings, users, audit logs | ✓ | ✗ | ✗ | ✗ |

Additional safeguards: administrators cannot demote or disable **their own account** (prevents lock-out); self-registration always creates `viewer` (elevation requires an admin).

## Input validation

- Pydantic v2 models on every request body with length bounds, regex patterns (`Field(pattern=...)`), and enum-validated statuses — 422 responses for malformed input.
- Query parameters bounded (`page_size ≤ 500`, scan `timeout ≤ 10s`, detection window ≤ 7 days).
- Port specs parsed and capped at 4096 ports per scan.
- Free-text searches are always parameterized through SQLAlchemy — never string-interpolated SQL.

## Red Team safety boundary

Only targets listed in `authorized_targets` (AppSetting; admin-managed in Settings UI) may be assessed:

- `scanner.is_target_authorized()` is the single gate called by `/api/redteam/*` endpoints.
- Unauthorized scan attempts → **403 + audited as `unauthorized_scan_attempt` (critical)**.
- Assessment functionality is discovery/configuration-checking only — no exploitation, no destructive actions.
- Collectors and scans run with the platform's own privileges; scope stays within the authorized list.

## Automation constraints

- Workflow registry is **code-defined** (`app/services/automations.py`); the run endpoint only accepts a registered `task_key` — user input cannot introduce new commands.
- User-controlled inputs are limited to per-task numeric/string config values applied inside those functions.
- No `shell=True`, no `eval`, no template interpolation anywhere in the execution path.

## Audit logging

`app/audit.py` records user, action, resource, severity, structured details with a timestamp for:
authentication events (success/failure/logout), RBAC changes, incident lifecycle, alert transitions, scan/recon/websec runs (and rejections), detection runs, automation runs, report generation/download, settings changes. Viewing audit logs requires administrator role.

## Secrets handling

- API keys and secrets are sourced from `.env` (git-ignored) or AppSetting rows; `.env.example` documents every variable without real values.
- Keys set via the Settings UI are stored server-side and **masked in responses** (`••••` + last 4).
- The repo pre-commit expectation: no credentials in git history (enforced by .gitignore patterns + review).
- `security_config_checker` automation surfaces weak secrets (default admin password, default SECRET_KEY, permissive `.env` mode) as part of runtime posture checks.

## Known limitations / threat model

| Threat | Mitigation | Residual risk |
|---|---|---|
| Stolen access token | short expiry, account revalidation | no revocation list — treat DB access as token revocation |
| Offline brute force of password hashes | bcrypt cost 12 | weak user-chosen passwords still enumerable |
| SQL injection | ORM parameterization everywhere | low |
| CSRF | pure JSON APIs + Bearer tokens (no cookie auth) | low |
| SSRF via websec/recon targets | authorized-target allowlist | an admin adding a public target to the list widens the surface — keep the list tight |
| API-key leakage from server | masked in UI responses; keys still exist server-side | DB compromise exposes keys |
| Log poisoning → XSS | descriptions rendered as text in React (no dangerouslySetInnerHTML) | none identified |
| Scan of unauthorized host | allowlist + 403 + audit | an admin can add a bad target — accountability via audit trail |

## Reporting honesty rules

- Provider results are returned **verbatim** with their real status (`not_configured`, `auth_error`, `rate_limited`, `no_data`) — never invented.
- Locally generated risk scores are labelled `local-analysis` and described as heuristics in every surface (API, UI, reports).
- Simulated seed data is labelled `SIM-` sources / `simulated` category, and the UI shows a persistent banner when present.
