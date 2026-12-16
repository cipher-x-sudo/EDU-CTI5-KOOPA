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
5. Scheduler jobs run on a **separate interval** (`KOOPA_TAKEDOWN_JOBS_INTERVAL_SECONDS`)
   inside `koopa scheduler`, with bounded concurrency for HTTP probes:
   - follow-up every `KOOPA_TAKEDOWN_FOLLOW_UP_HOURS` (default 48), max
     `KOOPA_TAKEDOWN_MAX_FOLLOW_UPS` (default 2), escalating to the next candidate.
     Manual `send_mode` never auto-emails — it records `follow_up_due` and alerts with
     kind `takedown_follow_up`. Failed / rate-limited sends do **not** increment the
     count; they schedule a short retry.
   - SLA overdue after `KOOPA_TAKEDOWN_SLA_HOURS` (default 168 = 7 days) → alert kind
     `takedown_overdue`
   - liveness (see below)

## Liveness

Outcomes: **up** | **down** | **unknown**.

| Outcome | Examples |
|---|---|
| down | NXDOMAIN, connection refused, HTTP 404/410, RDAP clientHold/serverHold, parked page |
| unknown | timeout, TLS error, 5xx, SSRF-blocked redirect hop, other 4xx |
| up | successful 2xx after guarded redirects |

- Checks are scheduled with `next_check_at` (default every
  `KOOPA_TAKEDOWN_LIVENESS_MINUTES` = 60). Taken-down targets recheck daily for
  `KOOPA_TAKEDOWN_RECHECK_DAYS` then stop.
- `taken_down` requires `KOOPA_TAKEDOWN_DOWN_STREAK` consecutive **down** results
  spanning at least `KOOPA_TAKEDOWN_DOWN_SPAN_HOURS` (default 2). Unknown does not
  increase the streak.
- Redirects are followed manually (max 5); **every hop** is SSRF-checked. No cookies.
  Residual DNS-rebinding risk between resolve and connect is documented in code
  (`koopa/takedowns/liveness.py`).
- Timeline events only on outcome changes (`liveness_changed`), plus
  `taken_down_verified` / `reappeared`. Latest result lives on the request
  (`last_check_at`, `last_check_status`).
- HTTP runs **outside** the tenant DB transaction.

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
| `KOOPA_TAKEDOWN_DOWN_SPAN_HOURS` | `2` | Min wall-clock span of downs |
| `KOOPA_TAKEDOWN_LIVENESS_MINUTES` | `60` | Active-request check interval |
| `KOOPA_TAKEDOWN_LIVENESS_CONCURRENCY` | `4` | Parallel HTTP probes |
| `KOOPA_TAKEDOWN_JOBS_INTERVAL_SECONDS` | `60` | Takedown job loop period |
| `KOOPA_TAKEDOWN_RECHECK_HOURS` | `24` | Interval after taken_down |
| `KOOPA_TAKEDOWN_RECHECK_DAYS` | `7` | Stop rechecking after this many days |
| `KOOPA_TAKEDOWN_MAX_REDIRECTS` | `5` | Hop limit for guarded fetch |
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
