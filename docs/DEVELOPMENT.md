# Development

## Run the stack with Docker

```bash
docker compose up -d --build
docker compose exec api koopa seed-demo    # Demo Bank + offline dashboard data + API key
# or: create-tenant / create-api-key by hand — see docs/demo.md
```

API docs: <http://localhost:8000/docs>. Add `--profile full` to also start OpenSearch and MinIO.

Compose publishes Postgres on host port **5432** by default (`KOOPA_PG_HOST_PORT`).
If another Postgres already binds 5432, set in `.env` (see `.env.example`):

```bash
KOOPA_PG_HOST_PORT=5433
KOOPA_DATABASE_URL=postgresql+asyncpg://koopa_app:koopa_app@localhost:5433/koopa
KOOPA_DATABASE_ADMIN_URL=postgresql+asyncpg://koopa:koopa@localhost:5433/koopa
```

Local pytest uses the same host port in `KOOPA_DATABASE_URL` / `KOOPA_DATABASE_ADMIN_URL`
(defaults in `tests/conftest.py` assume 5432; override those env vars when using 5433).

## Run locally (without Docker)

Requirements: Python 3.12+, PostgreSQL 16, Redis 7, [uv](https://docs.astral.sh/uv/).

```bash
# one-time database setup (as the postgres superuser)
psql -c "CREATE ROLE koopa LOGIN PASSWORD 'koopa'"
psql -c "CREATE ROLE koopa_app LOGIN PASSWORD 'koopa_app'"
psql -c "CREATE DATABASE koopa OWNER koopa"
psql -c "CREATE DATABASE koopa_test OWNER koopa"

cd backend
uv venv && uv pip install -e ".[dev]"
.venv/bin/koopa migrate
.venv/bin/koopa create-tenant --name "Demo Bank" --slug demo
.venv/bin/koopa create-api-key --tenant demo
.venv/bin/uvicorn koopa.main:app --reload     # API
.venv/bin/koopa worker                        # pipeline worker (separate shell)
.venv/bin/koopa scheduler                     # collector scheduler (separate shell)
.venv/bin/koopa notifier                      # alert notifier (separate shell)
```

Set `KOOPA_SCHEDULER_ENABLED=false` to keep the scheduler process idle in development.

| Variable | Default | Purpose |
|---|---|---|
| `KOOPA_SCHEDULER_INTERVAL_SECONDS` | `5` | Max seconds between scheduler ticks (also wakes on Redis `koopa:scheduler:wake`). |
| `KOOPA_SCHEDULER_CONCURRENCY` | `8` | Collectors run in parallel per tick. |
| `KOOPA_PG_HOST_PORT` | `5432` in Compose | Host port for Postgres when 5432 is taken (use `5433` and matching `KOOPA_DATABASE_URL`). |

See [scheduler.md](scheduler.md). For webhook / Slack / email alerts see [alerts.md](alerts.md)
(`KOOPA_SECRET_KEY`, `KOOPA_PUBLIC_URL`, optional `KOOPA_ALERTS_ALLOW_HTTP` for local http receivers).


## Two database roles
| Role | Used by | Why |
|---|---|---|
| `koopa` (owner) | migrations, `koopa create-tenant`, `koopa create-api-key` | owns the schema |
| `koopa_app` | API and workers | not the owner, so PostgreSQL row-level security always applies |

## Tests

```bash
cd backend
.venv/bin/pytest -q           # unit + integration (needs PostgreSQL and Redis; uses koopa_test and Redis db 15)
.venv/bin/ruff check koopa migrations tests && .venv/bin/ruff format --check koopa migrations tests

**Before every commit**, run the quality gate from the repo root:

```bash
make check                 # or: bash scripts/check.sh
# Windows: powershell -File scripts/check.ps1
```

That runs `ruff check . && ruff format --check . && pytest -q` inside `backend/`.
Optional: `pip install pre-commit && pre-commit install` (see `.pre-commit-config.yaml`).
```

## Try it

```bash
KEY=...   # from create-api-key
curl -H "X-API-Key: $KEY" -H 'content-type: application/json' \
  localhost:8000/v1/assets -d '{"type":"domain","value":"demobank.com.pk","criticality":5}'

curl -H "X-API-Key: $KEY" -H 'content-type: application/json' localhost:8000/v1/events -d '[{
  "source": "manual", "module": "brand", "category": "phishing-site",
  "observables": [{"type": "url", "value": "https://demobank-login.com/verify"}],
  "signals": {"live": true, "credential_harvesting": true}}]'

curl -H "X-API-Key: $KEY" localhost:8000/v1/findings
```

## Writing a collector

A module adds collectors that emit `RawEvent`s (see `backend/koopa/collectors/__init__.py`):

```python
from koopa.collectors import CollectorContext, register
from koopa.core.models.enums import Module
from koopa.core.pipeline.events import RawEvent

@register
class MyCollector:
    name = "my-collector"
    module = Module.BRAND
    schedule = "*/15 * * * *"

    async def run(self, ctx: CollectorContext):
        yield RawEvent(source=self.name, module=self.module, category="lookalike-domain",
                       observables=[{"type": "domain-name", "value": "example-bank.top"}])
```

Events go to the bus (`koopa.bus.publish_raw`) or to `POST /v1/events`. The pipeline does normalisation, asset matching, risk scoring, graph updates and deduplication; collectors only report what they saw.
