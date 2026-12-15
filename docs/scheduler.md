# Collector scheduler

Collectors declare a `schedule` ClassVar (cron, or `None` for streaming). Until the
scheduler exists they only ran via `koopa run-collector`. The scheduler process runs
due jobs across tenants on a short poll loop.

## Process layout

`koopa scheduler` is a **separate process** from `koopa worker`, not a task inside the
worker.

- Workers scale with Redis Stream consumer load; the scheduler scales with the number of
  tenants × collectors and needs a Redis lock so replicas never run the same job twice.
- Coupling ticks to stream consumption would stall schedules when the pipeline is busy
  (or run them too eagerly when it is idle).
- `docker-compose.yml` already mirrors this with distinct `worker` and `scheduler`
  services on the same image.

## Behaviour

1. Every ~`KOOPA_SCHEDULER_INTERVAL_SECONDS` (default 30) the process lists tenants,
   ensures each has schedule rows, and selects due rows:
   - `enabled` and `next_run_at <= now`, or
   - `run_requested` (from `POST /v1/collectors/{name}/run`)
2. Due jobs in one tick run with bounded concurrency (`KOOPA_SCHEDULER_CONCURRENCY`,
   default 4) so one slow collector does not serialise the rest.
3. Streaming collectors (`schedule is None`) are never due on cron; they can still be
   started with **Run now**.
4. A Redis lock `koopa:scheduler:lock:{tenant_id}:{collector}` (NX + TTL) prevents
   double runs across replicas.
5. Each run is wrapped in `asyncio.wait_for` (`KOOPA_SCHEDULER_RUN_TIMEOUT`, default 300s).
6. Status, error and event count are written to `collector_schedules` and a row in
   `collector_runs`; `next_run_at` is recomputed with croniter.
7. One failing collector does not stop the tick for others.
8. On start and each tick, runs still `running` after timeout + 60 s grace are marked
   `error` with `abandoned (scheduler restarted or crashed)` (same for
   `collector_schedules.last_status`).

## Timeouts and Redis locks

Collectors that block in `asyncio.to_thread` (for example AI Threats scanners) keep
running after `asyncio.wait_for` raises. On timeout the scheduler **does not** delete the
Redis lock early: the lock TTL is at least **2×** the run timeout (and at least
`timeout + 30` s). That way a timed-out job cannot be started again while the old thread
may still be working. Successful and failed (non-timeout) runs still release the lock in
`finally`.

## Defaults for a new tenant

Every registered collector gets a schedule row with **`enabled=true`**. Cron is null
(use the collector's ClassVar). Streaming collectors are enabled in the UI but skipped
by the loop until requested.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `KOOPA_SCHEDULER_ENABLED` | `true` | When `false`, the process stays up but runs no jobs (dev kill switch) |
| `KOOPA_SCHEDULER_INTERVAL_SECONDS` | `30` | Poll interval |
| `KOOPA_SCHEDULER_RUN_TIMEOUT` | `300` | Per-run timeout in seconds |
| `KOOPA_SCHEDULER_CONCURRENCY` | `4` | Max concurrent collector runs per tick |

## API

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/v1/collectors` | viewer | Registered collectors merged with this tenant's schedule rows |
| PUT | `/v1/collectors/{name}` | admin | Enable/disable, cron override, config JSON |
| POST | `/v1/collectors/{name}/run` | analyst | Queue an immediate run (`run_requested`) |
| GET | `/v1/collectors/{name}/runs` | viewer | Recent run history |

Unknown collector names return 404. Invalid cron strings return 422.

## Data model

- `collector_schedules` — one row per (tenant, collector): enabled, cron override,
  config, last_* fields, `next_run_at`, `run_requested`.
- `collector_runs` — append-only history (status, trigger, event_count, error,
  timestamps). The scheduler keeps the latest ~100 runs per collector; the API pages
  the rest. A separate table (vs JSONB on the schedule) keeps RLS simple and makes
  “recent runs” queryable without rewriting the schedule row.

Both tables use the same tenant RLS policy and `koopa_app` grants as other tenant tables.

## CLI

```bash
koopa scheduler                          # long-running process
koopa collectors                         # list name / module / schedule
koopa run-collector <name> --tenant demo # one-shot (unchanged)
```
