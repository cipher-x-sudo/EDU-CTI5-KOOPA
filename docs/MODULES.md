# Building a module

A module lives in `backend/koopa/modules/<name>/` and plugs into the CTI core. Modules never
import each other; they exchange data only through the core.

```
backend/koopa/modules/<name>/
├── __init__.py        # import collectors here so @register runs
├── collectors.py      # classes decorated with @koopa.collectors.register
├── api.py             # optional: `router = APIRouter(prefix="/v1/<name>", tags=["<name>"])`
├── models.py          # optional: extra tables (SQLAlchemy, subclass koopa.core.models.Base)
└── ...
backend/tests/modules/test_<name>_*.py
```

## Rules
1. **Produce RawEvents, not findings.** Collectors yield `koopa.core.pipeline.events.RawEvent`;
   the core pipeline does normalisation, asset matching, scoring, graph and dedupe.
2. **Routers are mounted automatically** (`koopa.modules.routers()`); auth with
   `koopa.api.deps.require(Role.X)` and `get_session` (tenant-scoped, RLS).
3. **Extra tables** need an Alembic revision in `backend/migrations/versions/` with
   `down_revision = "0001"` and the module's revision id:
   exposure `1001`, fraud `2001`, analyst `3001`, detection `4001`, ai_threats `5001`,
   identity `6001`, darkweb `7001`, surface `8001`.
   Tenant-owned tables must have `tenant_id` and the same RLS policy as the core tables
   (see `0001_initial_schema.py`) and grants for the runtime role.
4. **Network access is optional at test time.** Every external source (CT logs, DNS, model
   hubs, LLM APIs) sits behind an interface with an offline fake used in tests.
5. **Licenses.** MIT/Apache/BSD/GPL-3/AGPL dependencies are fine; no GPL-2.0-only code.
   Record new third-party code in `THIRD_PARTY.md`.

## Running collectors
```bash
koopa collectors                                   # list
koopa run-collector <name> --tenant demo --limit 100 --config '{"key": "value"}'
```
