# Workspaces, users and limits

A **workspace** is a KOOPA tenant: its own assets, collectors, findings, cases, alerts and
sharing settings. Isolation is enforced by PostgreSQL row-level security, so one workspace
can never read another's rows, whichever way you sign in.

## Two ways to sign in

| | API key | User account |
|---|---|---|
| Header | `X-API-Key: kpa_…` | `Authorization: Bearer kss_…` + `X-Workspace: <slug or id>` |
| Workspaces | exactly one per key | every workspace the user is a member of |
| Role | the key's role | the membership's role in that workspace |
| Create | *Workspace & Team → API keys* or `koopa create-api-key --tenant <slug> --role admin` | *Workspace & Team → Add a member* or `koopa create-user` |

Both keep working side by side; scripts and integrations usually use keys, people use
accounts.

## Users and memberships

- `POST /v1/auth/login {email, password}` returns a session token (14 days), the user and
  their workspaces. `GET /v1/auth/me`, `POST /v1/auth/logout`, `POST /v1/auth/password`.
- Passwords are scrypt-hashed (stdlib); session tokens and API keys are stored as SHA-256.
  Ten wrong passwords for one email lock it for 15 minutes. Changing the password signs
  out every other session.
- One user can belong to many workspaces, with a different role in each (`memberships`).
- Workspace admins manage members: `GET/POST /v1/workspace/members`,
  `PATCH/DELETE /v1/workspace/members/{user_id}`. Adding an unknown email creates the
  user with a temporary password returned once; they must change it at first sign-in.
  You cannot change your own access, and a workspace always keeps at least one admin.
- **Platform admins** (`koopa create-user --platform-admin`) can open every workspace as
  admin and create/delete workspaces: `GET/POST /v1/platform/workspaces`,
  `DELETE /v1/platform/workspaces/{slug}?confirm={slug}` (deletes all of its data).
  Creating and deleting tenants uses the owner database role; the runtime role still cannot
  write `tenants` except a workspace's own `name` and `settings`.

```sh
docker compose exec api koopa create-user --email you@example.com --platform-admin \
  --tenant real-proof --role admin   # prints a temporary password once
```

## API keys

Workspace admins manage keys on *Workspace & Team* or through the API:
`GET /v1/workspace/api-keys` (name, prefix, role, created, last used, revoked; never the key),
`POST /v1/workspace/api-keys {name, role}` (returns `key` once) and
`DELETE /v1/workspace/api-keys/{id}` (revokes it at once). The key you are signed in with
cannot revoke itself. Keys are written through the owner connection; the runtime role still
cannot insert into `api_keys`.

## Current workspace

- `GET /v1/workspace`: id, slug, name, your role, how you signed in, limits, usage today.
- `PATCH /v1/workspace {name, limits}` (admin).
- `GET /v1/workspace/summary`: open findings by severity, collector errors, last finding
  and last run; the Workspaces page calls it once per workspace.

## Daily limits

The Apify, LLM and similar keys are shared by every workspace, so each workspace can have
daily budgets in `tenants.settings.limits` (empty = unlimited, reset 00:00 UTC, counted in
Redis):

| Limit | Counts |
|---|---|
| `llm_calls_per_day` | AI Analyst calls and `triage.inspect` page classification |
| `sandbox_pages_per_day` | pages `triage.inspect` opens in Obscura |
| `search_queries_per_day` | `exposure.dorks` search queries (Google CSE / Apify) |

When a budget runs out the AI Analyst returns an LLM error, `triage.inspect` stops and
continues in its next run, and `exposure.dorks` runs only the queries still allowed.
