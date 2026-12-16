# Takedowns

Abuse-report workflow for lookalike domains, phishing sites, fake social profiles and
similar brand abuse. An analyst opens a finding, KOOPA discovers abuse contacts, drafts
a report, and after **approval** submits it (email and/or manual). The scheduler tracks
SLA, follow-ups and liveness until the content is gone.

## Workflow

```
finding → draft (contacts + report) → approved → submitted → acknowledged → taken_down
                                              ↘ rejected / failed / withdrawn
```

1. **Create** from a finding (`POST /v1/takedowns`). Only findings that match a **tenant
   asset** are allowed — no free-form takedowns of arbitrary sites.
2. Contacts are discovered via **RDAP** (domain + resolved IP) and a static **platform
   directory** (`koopa/takedowns/data/platforms.json`). Candidates are ranked
   registrar → hosting → platform. Form-only contacts force `send_mode=manual`.
3. **Approve** (admin or analyst), then **Submit**.
4. Email send uses `KOOPA_TAKEDOWN_SMTP_*`. When `KOOPA_TAKEDOWN_DRY_RUN=true` (default),
   KOOPA logs instead of sending.
5. Scheduler jobs (same `koopa scheduler` process):
   - follow-up every `KOOPA_TAKEDOWN_FOLLOW_UP_HOURS` (default 48), max
     `KOOPA_TAKEDOWN_MAX_FOLLOW_UPS` (default 2), escalating to the next candidate
   - SLA overdue after `KOOPA_TAKEDOWN_SLA_HOURS` (default 168 = 7 days) → alert kind
     `takedown_overdue`
   - liveness: DNS + HTTP (SSRF-guarded); 3 consecutive downs → `taken_down` and finding
     `resolved`; if it comes back → reopen finding + `reopened` alert

## Sender identity

Per-tenant `tenants.settings.contact_name` / `contact_email`. If unset, platform fallback
`KOOPA_TAKEDOWN_SENDER_NAME` / `KOOPA_TAKEDOWN_SENDER_EMAIL`.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `KOOPA_TAKEDOWN_DRY_RUN` | `true` | Log instead of SMTP send |
| `KOOPA_TAKEDOWN_SLA_HOURS` | `168` | Overdue after submit (7 days) |
| `KOOPA_TAKEDOWN_FOLLOW_UP_HOURS` | `48` | First / next follow-up delay |
| `KOOPA_TAKEDOWN_MAX_FOLLOW_UPS` | `2` | Cap on automatic follow-ups |
| `KOOPA_TAKEDOWN_RATE_LIMIT_PER_HOUR` | `10` | Per abuse-contact submit/follow-up cap |
| `KOOPA_TAKEDOWN_DOWN_STREAK` | `3` | Consecutive downs before taken_down |
| `KOOPA_TAKEDOWN_SENDER_NAME` | `KOOPA Takedown Desk` | Fallback From name |
| `KOOPA_TAKEDOWN_SENDER_EMAIL` | `takedowns@localhost` | Fallback From address |
| `KOOPA_TAKEDOWN_SMTP_HOST` | _(empty)_ | Required when dry-run is false |

## API

| Method | Path | Role |
|---|---|---|
| GET | `/v1/takedowns` | viewer |
| POST | `/v1/takedowns` | analyst |
| GET | `/v1/takedowns/{id}` | viewer |
| POST | `/v1/takedowns/{id}/approve` | analyst |
| POST | `/v1/takedowns/{id}/submit` | analyst |
| POST | `/v1/takedowns/{id}/mark` | analyst |
| POST | `/v1/takedowns/{id}/withdraw` | analyst |
| POST | `/v1/takedowns/{id}/notes` | analyst |
| GET | `/v1/takedowns/{id}/evidence` | viewer |
| GET | `/v1/takedowns/contacts?target=` | viewer |

## Legal / ethics

Use only for **your organisation’s own brand and assets**. Keep evidence. Do not use
KOOPA to harass third parties or to take down content you do not own. Platform form
URLs in the directory are public report paths; do not invent abuse mailboxes.
