# Alerts

Notify a team when findings are **created**, **escalated**, or **reopened**. Channels
(webhook, Slack, email), rules, and delivery history are tenant-scoped. New tenants
start with **no rules** — configure them under **Settings → Alerts** or the API.

## Process layout

`koopa notifier` is a **separate process** from the pipeline worker.

- Workers publish finding-change events on `koopa.findings` **after** the DB commit.
- The notifier consumes a dedicated Redis consumer group (`KOOPA_ALERTS_GROUP`, default
  `koopa-alerts`), matches enabled rules, and delivers outbound messages.
- `docker-compose.yml` runs a `notifier` service on the same image.

## Channels

| Type | Secrets (encrypted at rest) | Config |
|---|---|---|
| `webhook` | `url`, optional `signing_secret` | — |
| `slack` | `webhook_url` | — |
| `email` | optional `smtp_password` | `smtp_host`, `from`, `to`, optional `smtp_port` / `smtp_user` |

Secrets use Fernet derived from `KOOPA_SECRET_KEY`. The API never returns plaintext —
only a masked suffix. Webhook / Slack URLs are checked for SSRF (no private, loopback,
link-local, or metadata addresses). HTTPS is required unless `KOOPA_ALERTS_ALLOW_HTTP=true`
(dev only).

Webhook bodies are JSON. If `signing_secret` is set, KOOPA adds
`X-Koopa-Signature: sha256=<hmac>` over the raw body.

## Rules

A rule matches when:

1. `enabled`
2. finding severity ≥ `min_severity` (default `high`)
3. `change_kinds` empty or contains the event kind
4. optional `modules` / `categories` filters pass

Matching channels receive one idempotent delivery per
`(finding_id, channel_id, kind)`. Retries stay `queued` until `KOOPA_ALERTS_MAX_ATTEMPTS`
(default 5). Per-channel rate limit: `KOOPA_ALERTS_RATE_LIMIT_PER_MINUTE` (default 20);
overflow sends a single summary with kind `rate_limit`.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `KOOPA_SECRET_KEY` | `dev-only-change-me-koopa-secret-key` | Fernet key material for channel secrets |
| `KOOPA_PUBLIC_URL` | `http://localhost:8000` | Base URL in alert message links |
| `KOOPA_ALERTS_GROUP` | `koopa-alerts` | Redis consumer group |
| `KOOPA_ALERTS_HTTP_TIMEOUT` | `10` | Outbound HTTP / SMTP timeout (seconds) |
| `KOOPA_ALERTS_ALLOW_HTTP` | `false` | Allow `http://` webhook targets |
| `KOOPA_ALERTS_MAX_ATTEMPTS` | `5` | Delivery retries before `failed` |
| `KOOPA_ALERTS_RATE_LIMIT_PER_MINUTE` | `20` | Sent deliveries per channel per minute |

## API

- `GET/POST /v1/alerts/channels`, `PUT/DELETE /v1/alerts/channels/{id}`,
  `POST /v1/alerts/channels/{id}/test`
- `GET/POST /v1/alerts/rules`, `PUT/DELETE /v1/alerts/rules/{id}`
- `GET /v1/alerts/deliveries`

Admin role for create/update/delete/test; viewer can list.

## Local run

```bash
.venv/bin/koopa notifier   # separate shell alongside api / worker / scheduler
```

Demo Bank seed creates a **disabled** example webhook (`https://example.com/...`) and a
“High and critical” rule so the Alerts UI has something to show without sending traffic.
