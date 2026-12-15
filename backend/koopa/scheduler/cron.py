"""Cron helpers for collector schedules (5-field expressions via croniter)."""

from datetime import UTC, datetime

from croniter import croniter


def validate_cron(expr: str) -> str:
    """Return a normalised cron string or raise ValueError."""
    expr = expr.strip()
    if not expr:
        raise ValueError("cron expression is empty")
    parts = expr.split()
    if len(parts) != 5:
        raise ValueError("cron must have exactly 5 fields (min hour dom month dow)")
    try:
        croniter(expr, datetime.now(UTC))
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"invalid cron expression: {expr}") from exc
    return expr


def next_run_at(expr: str, after: datetime | None = None) -> datetime:
    """Next fire time strictly after ``after`` (default: now, UTC)."""
    base = after or datetime.now(UTC)
    base = base.replace(tzinfo=UTC) if base.tzinfo is None else base.astimezone(UTC)
    itr = croniter(validate_cron(expr), base)
    nxt = itr.get_next(datetime)
    if nxt.tzinfo is None:
        nxt = nxt.replace(tzinfo=UTC)
    return nxt.astimezone(UTC)
