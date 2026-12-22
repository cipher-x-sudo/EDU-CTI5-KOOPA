# Identity Exposure module

Package: `backend/koopa/modules/identity/` · Migration: `6001` (branch label `identity`) · Module id: `identity`

Surfaces employee and customer credential exposure from stealer logs, Hudson Rock
OSINT aggregates, and (when configured) GitHub secret search. Identities are
**masked at rest**; analysts and admins may reveal fields under audit.

## Privacy

| Field | At rest | API list / viewers | Reveal (`POST …/reveal`) |
|---|---|---|---|
| Email / username | Fernet cipher + masked copy | Masked only | Analyst+ · audited |
| Password | Salted SHA-256 (tenant-scoped) + mask + strength meta | Mask / meta only | Never returned |
| Cookies | Name + expiry metadata | Same | No values |
| Hudson Rock | Domain aggregates only | Same | n/a |

`HIBP` stays **NotConfigured** in this release. GitHub code search uses
`KOOPA_GITHUB_TOKEN` (fine-grained PAT, public repos read-only).

## Collectors

| Name | Source | Notes |
|---|---|---|
| `identity.hudsonrock` | Cavalier free OSINT API | Top-level domain aggregates (`total`, `employees`, `users`, `third_parties`, `stealerFamilies`); URL lists reduced to counts + masked examples. Any employee or third-party infection → `infostealer-infection` (high); customers only → `customer-infostealer-exposure` (low), since every big consumer site has infected customers |
| `identity.stealer-import` | `config.path` file/zip | Combo lines, `Passwords.txt`, `Cookies/`; zip-bomb guards |
| `identity.hibp` | — | Always `NotConfigured` |
| `identity.secret-leaks` | GitHub code search | Requires `KOOPA_GITHUB_TOKEN`; fake mode for offline tests |

## API (`/v1/identity`)

* `GET /status` — source configuration flags
* `POST /import?filename=` — raw stealer bytes in the body (analyst+; same pattern as AI Threats file scan)
* `GET /exposures`, `GET /exposures/{id}` — masked rows
* `POST /exposures/{id}/reveal` — decrypt email/username; writes `identity_audit_events`
* `GET /people` — rollups by `person_key`
* `POST /check/hudsonrock?domain=` — live aggregate probe (not ingested)

## Risk categories / signals

Categories: `leaked-credential`, `infostealer-infection`, `session-cookie-exposure`,
`breach-exposure`, `secret-leak`, `vip-exposure`.

Signals: `live_session_cookie`, `session_cookies`, `recent_infection`,
`corporate_sso_url`, `password_reused`, `vip`, `old_breach`.

## Verify

```bash
koopa verify-collectors --only identity.hudsonrock --live --brand HBL --domains hbl.com,hblibank.com.pk
```

Do **not** pass `--ingest` for Hudson Rock live checks when you only want aggregates.
