# Detection Rules — Logic, Thresholds, Limitations

The detection engine (`app/services/detection_engine.py`) evaluates **stored** SecurityEvents
inside an analysis window and raises findings. Findings become **Alerts**; critical/high
findings additionally auto-create an **Incident**.

> **Positioning:** these are heuristic rules that surface *indicators of suspicious
> activity*. They do **not** prove an attack occurred, and they never attribute
> activity to a specific actor. An alert means "look at this", nothing more.

## Rule catalog

| ID | Name | Fires when | Severity |
|---|---|---|---|
| brute_force | Repeated failed logins (brute-force indicator) | ≥ `brute_force_threshold` auth_failed from one source_ip within `brute_force_window_minutes`; ×2 threshold escalates to critical | high / critical |
| failed_login_burst | Account-targeted burst | ≥ `failed_login_alert_threshold` failures against one user account in the window | high |
| off_hours_login | Off-hours successful logon | auth_success between `off_hours_start`–`off_hours_end` (default 00:00–06:00) | medium |
| invalid_user_sweep | Username enumeration | ≥ `brute_force_threshold` *distinct* invalid usernames probed from one source_ip | high |
| account_creation | User account created | any `account_created` event (useradd / Windows 4720) | medium |
| privilege_escalation | Privilege indicators | sudo COMMAND, group membership change, root session (su), Windows 4672/4728/4732 | high |
| suspicious_process | Suspicious process pattern | process name/description matches known tooling list (mimikatz, psexec, hydra, hashcat, sqlmap, meterpreter, nc -e, …) | high |
| unusual_auth_volume | Auth volume anomaly | one source's successful auth count > 3× the runner-up AND > 4× failed-login threshold AND ≥ 10 | medium |

## Thresholds & where they live

Effective values resolve as **DB `app_settings` override → env default**:

| Key | Default | Meaning |
|---|---|---|
| brute_force_threshold | 10 | failed logins from one IP before R1/R4 fires |
| brute_force_window_minutes | 10 | R1 window |
| failed_login_alert_threshold | 5 | failures against one account (R2) / volume multiplier (R8) |
| off_hours_start / off_hours_end | 0 / 6 | R3 window (local server time) |

Editable at runtime by administrators (Settings → Detection Thresholds, or
`PUT /api/admin/settings`) — effective immediately, no restart required.

## Event classification (inputs)

`logparser.py` normalizes raw lines before rules run:

| Log type | Recognized |
|---|---|
| Linux auth | sshd failed/accepted logins, invalid users, preauth disconnects, sudo COMMAND, useradd, group changes, su sessions |
| Windows Security | 4624, 4625, 4648, 4672, 4720, 4722, 4726, 4728, 4732, 4688, 4698, 5145, 1102, 7045 |
| JSON lines | any `{"event_type","severity","description","source_ip"}` payload |
| syslog / raw | best-effort Linux-style parsing; unparseable lines stored as `unparsed` (info) — never dropped silently |

## Known limitations (deliberately documented, not hidden)

1. **No sessionization** — "one source_ip" is address-based; NAT pools can aggregate many humans into one apparent source (false positives), and distributed attackers split across IPs evade per-IP thresholds (false negatives).
2. **Timestamps are server-parse-time** for logs lacking timestamps; syslog year is inferred as the current year.
3. **Off-hours uses server-local time**, not the asset's timezone.
4. **Regex heuristics** — crafted log lines can fail to parse; parse failures are stored (info) rather than silently lost.
5. **No statistical basining** — thresholds are static, not learned; R8 is a crude outlier check, not ML.
6. **No dedupe across runs** beyond open-alert (rule_id, title) matching — the same underlying condition re-alerts after resolution.
7. **Coverage gaps** — lateral movement, DNS tunneling, beaconing cadence and data-exfil volume are NOT covered by v1 rules.
8. **Simulated data caveat** — events seeded by `app.seed.py` carry `category=simulated` and sources prefixed `SIM-`; they participate in rule evaluation like any other event (the UI warns when simulated data exists).

## Tuning guidance

- Noisy sensor? Raise `brute_force_threshold` or split sources per-host at ingestion.
- Missed slow-drip attacks? Lower `failed_login_alert_threshold` and lengthen the analysis window (`window_minutes` on the run call, up to 7 days).
- Change windows / approved account creations? Review `account_creation` alerts rather than suppressing the rule — context is what turns an indicator into a benign event.
