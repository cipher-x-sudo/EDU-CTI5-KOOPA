"""Evaluate rules and record/send deliveries (idempotent, with retries and rate limits)."""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.alerts.channels import AlertMessage, build_message, deliver
from koopa.alerts.matching import FindingSnapshot, rule_matches
from koopa.alerts.models import AlertChannel, AlertDelivery, AlertRule
from koopa.config import get_settings
from koopa.core.models import Asset, Finding
from koopa.db import admin_session, tenant_session

log = logging.getLogger("koopa.alerts")


def delivery_dedupe(finding_id: uuid.UUID, kind: str, *, severity: str, last_seen: str) -> str:
    """Idempotency key distinguishing escalations and reopens."""
    if kind == "created":
        return f"{finding_id}:created"
    if kind == "escalated":
        return f"{finding_id}:escalated:{severity}"
    if kind == "reopened":
        return f"{finding_id}:reopened:{last_seen}"
    if kind == "takedown_overdue":
        # One overdue alert per finding per UTC day
        day = datetime.now(UTC).strftime("%Y%m%d")
        return f"{finding_id}:takedown_overdue:{day}"
    if kind == "takedown_follow_up":
        day = datetime.now(UTC).strftime("%Y%m%d%H")
        return f"{finding_id}:takedown_follow_up:{day}"
    return f"{finding_id}:{kind}"


def rate_limit_dedupe(channel_id: uuid.UUID, when: datetime | None = None) -> str:
    when = when or datetime.now(UTC)
    bucket = when.astimezone(UTC).strftime("%Y%m%d%H%M")
    return f"rate_limit:{channel_id}:{bucket}"


def backoff_delay(attempts: int) -> timedelta:
    """Delay after a failed attempt: base * 2^(attempts-1), capped."""
    settings = get_settings()
    exp = max(attempts - 1, 0)
    seconds = min(
        settings.alerts_backoff_base_seconds * (2**exp),
        settings.alerts_backoff_cap_seconds,
    )
    return timedelta(seconds=seconds)


@dataclass
class _PendingSend:
    delivery_id: uuid.UUID
    channel: AlertChannel
    message: AlertMessage


async def _finding_bundle(
    session: AsyncSession, finding_id: uuid.UUID
) -> tuple[FindingSnapshot, str | None, Finding] | None:
    f = await session.get(Finding, finding_id)
    if f is None:
        return None
    asset_value = None
    if f.asset_id:
        asset = await session.get(Asset, f.asset_id)
        asset_value = asset.value if asset else None
    snap = FindingSnapshot(
        id=f.id,
        severity=f.severity,
        module=f.module,
        category=f.category,
        risk_score=f.risk_score,
        title=f.title,
        status=f.status,
    )
    return snap, asset_value, f


async def matching_channel_ids(
    session: AsyncSession, finding: FindingSnapshot, kind: str
) -> list[uuid.UUID]:
    rules = (await session.execute(select(AlertRule).where(AlertRule.enabled.is_(True)))).scalars()
    ids: list[uuid.UUID] = []
    for rule in rules:
        if rule_matches(rule, finding, kind):
            ids.extend(rule.channel_ids or [])
    seen: set[uuid.UUID] = set()
    out: list[uuid.UUID] = []
    for i in ids:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


async def ensure_delivery_row(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    finding_id: uuid.UUID | None,
    channel_id: uuid.UUID,
    kind: str,
    dedupe: str,
    summary: str = "",
    status: str = "queued",
) -> AlertDelivery | None:
    """Insert idempotent delivery row; return None if already present."""
    stmt = (
        insert(AlertDelivery)
        .values(
            tenant_id=tenant_id,
            finding_id=finding_id,
            channel_id=channel_id,
            kind=kind,
            dedupe=dedupe,
            status=status,
            attempts=0,
            payload_summary=summary[:2000],
            next_attempt_at=datetime.now(UTC) if status == "queued" else None,
        )
        .on_conflict_do_nothing(constraint="uq_alert_deliveries_dedupe")
        .returning(AlertDelivery)
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def rate_limited(session: AsyncSession, channel_id: uuid.UUID) -> bool:
    """Count only finding deliveries that were sent (not rate_limit summaries)."""
    settings = get_settings()
    since = datetime.now(UTC) - timedelta(minutes=1)
    n = await session.scalar(
        select(func.count())
        .select_from(AlertDelivery)
        .where(
            AlertDelivery.channel_id == channel_id,
            AlertDelivery.status == "sent",
            AlertDelivery.kind != "rate_limit",
            AlertDelivery.sent_at >= since,
        )
    )
    return (n or 0) >= settings.alerts_rate_limit_per_minute


def _detach_channel(channel: AlertChannel) -> AlertChannel:
    """Copy channel so deliver() can run outside the originating session."""
    return AlertChannel(
        id=channel.id,
        tenant_id=channel.tenant_id,
        type=channel.type,
        name=channel.name,
        enabled=channel.enabled,
        config=dict(channel.config or {}),
        secrets=dict(channel.secrets or {}),
    )


async def process_finding_change(
    tenant_id: uuid.UUID,
    finding_id: uuid.UUID,
    kind: str,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> list[AlertDelivery]:
    """Match rules and deliver (HTTP outside the DB transaction).

    If the finding is not visible yet (publish raced ahead of commit), retry a few
    times with short backoff instead of dropping the event.
    """
    settings = get_settings()
    own_client = http_client is None
    client = http_client or httpx.AsyncClient()
    pending: list[_PendingSend] = []
    suppressed_ids: list[uuid.UUID] = []
    summary_pending: list[_PendingSend] = []
    attempts = max(1, settings.alerts_finding_ready_attempts)
    delay = settings.alerts_finding_ready_delay_seconds
    try:
        ready = False
        for attempt in range(attempts):
            async with tenant_session(tenant_id) as session:
                bundle = await _finding_bundle(session, finding_id)
                if bundle is None:
                    pass  # retry below
                else:
                    ready = True
                    snap, asset, finding = bundle
                    channel_ids = await matching_channel_ids(session, snap, kind)
                    if not channel_ids:
                        return []
                    last_seen = finding.last_seen.isoformat() if finding.last_seen else ""
                    dedupe = delivery_dedupe(
                        finding.id, kind, severity=finding.severity, last_seen=last_seen
                    )
                    msg = build_message(
                        title=finding.title,
                        severity=finding.severity,
                        risk_score=finding.risk_score,
                        module=finding.module,
                        category=finding.category,
                        asset=asset,
                        first_seen=(finding.first_seen.isoformat() if finding.first_seen else None),
                        last_seen=(finding.last_seen.isoformat() if finding.last_seen else None),
                        finding_id=str(finding.id),
                        kind=kind,
                    )
                    channels = {
                        c.id: c
                        for c in (
                            await session.execute(
                                select(AlertChannel).where(
                                    AlertChannel.id.in_(channel_ids),
                                    AlertChannel.enabled.is_(True),
                                )
                            )
                        )
                        .scalars()
                        .all()
                    }
                    overflow: list[tuple[AlertChannel, str]] = []
                    for cid in channel_ids:
                        channel = channels.get(cid)
                        if channel is None:
                            continue
                        if await rate_limited(session, cid):
                            row = await ensure_delivery_row(
                                session,
                                tenant_id,
                                finding.id,
                                cid,
                                kind,
                                dedupe,
                                msg.text[:500],
                                status="suppressed",
                            )
                            if row is not None:
                                suppressed_ids.append(row.id)
                                overflow.append((channel, finding.title))
                            continue
                        row = await ensure_delivery_row(
                            session,
                            tenant_id,
                            finding.id,
                            cid,
                            kind,
                            dedupe,
                            msg.text[:500],
                        )
                        if row is None:
                            continue
                        pending.append(_PendingSend(row.id, _detach_channel(channel), msg))

                    if overflow:
                        summary_pending.extend(
                            await _queue_rate_limit_summaries(
                                session, tenant_id, overflow, kind, msg
                            )
                        )
            if ready:
                break
            if attempt + 1 < attempts:
                await asyncio.sleep(delay * (2**attempt))

        if not ready:
            log.warning(
                "finding %s not visible after %s attempts; dropping change %s",
                finding_id,
                attempts,
                kind,
            )
            return []

        # HTTP outside the DB transaction
        results: list[AlertDelivery] = []
        for item in pending + summary_pending:
            await _send_outside_tx(tenant_id, item, client, settings.alerts_max_attempts)
        async with tenant_session(tenant_id) as session:
            ids = [p.delivery_id for p in pending + summary_pending] + suppressed_ids
            if ids:
                rows = (
                    (await session.execute(select(AlertDelivery).where(AlertDelivery.id.in_(ids))))
                    .scalars()
                    .all()
                )
                results = list(rows)
        return results
    finally:
        if own_client:
            await client.aclose()


async def _queue_rate_limit_summaries(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    overflow: list[tuple[AlertChannel, str]],
    kind: str,
    msg: AlertMessage,
) -> list[_PendingSend]:
    """At most one summary delivery per channel per minute bucket; not rate-limited itself."""
    pending: list[_PendingSend] = []
    # Group titles per channel
    by_channel: dict[uuid.UUID, tuple[AlertChannel, list[str]]] = {}
    for channel, title in overflow:
        if channel.id not in by_channel:
            by_channel[channel.id] = (channel, [])
        by_channel[channel.id][1].append(title)

    now = datetime.now(UTC)
    for channel_id, (channel, titles) in by_channel.items():
        dedupe = rate_limit_dedupe(channel_id, now)
        text = (
            f"KOOPA suppressed {len(titles)} further {kind} alert(s) this minute (rate limit).\n"
            f"Latest: {', '.join(titles[-5:])}\n{msg.finding_url}"
        )
        summary = build_message(
            title=f"Rate limit: suppressed alerts ({kind})",
            severity=msg.severity,
            risk_score=msg.risk_score,
            module=msg.module,
            category=msg.category,
            asset=msg.asset,
            first_seen=msg.first_seen,
            last_seen=msg.last_seen,
            finding_id=None,
            kind="rate_limit",
        )
        summary.text = text
        row = await ensure_delivery_row(
            session,
            tenant_id,
            None,
            channel_id,
            "rate_limit",
            dedupe,
            text[:500],
        )
        if row is not None:
            pending.append(_PendingSend(row.id, _detach_channel(channel), summary))
    return pending


async def _send_outside_tx(
    tenant_id: uuid.UUID,
    item: _PendingSend,
    client: httpx.AsyncClient,
    max_attempts: int,
) -> None:
    error: str | None = None
    sent_at: datetime | None = None
    try:
        await deliver(item.channel, item.message, client)
        sent_at = datetime.now(UTC)
    except Exception as exc:
        error = str(exc)[:2000]

    async with tenant_session(tenant_id) as session:
        row = await session.get(AlertDelivery, item.delivery_id)
        if row is None:
            return
        row.attempts = (row.attempts or 0) + 1
        if error is None:
            row.status = "sent"
            row.sent_at = sent_at
            row.last_error = None
            row.next_attempt_at = None
        else:
            row.last_error = error
            if row.attempts >= max_attempts:
                row.status = "failed"
                row.next_attempt_at = None
                log.warning("alert delivery %s failed permanently: %s", row.id, error)
            else:
                row.status = "queued"
                row.next_attempt_at = datetime.now(UTC) + backoff_delay(row.attempts)
                log.info("alert delivery %s attempt %s failed: %s", row.id, row.attempts, error)


async def send_test(tenant_id: uuid.UUID, channel_id: uuid.UUID) -> AlertDelivery:
    settings = get_settings()
    msg = build_message(
        title="KOOPA test alert",
        severity="info",
        risk_score=0,
        module="core",
        category="test",
        asset=None,
        first_seen=None,
        last_seen=None,
        finding_id=None,
        kind="test",
    )
    async with tenant_session(tenant_id) as session:
        channel = await session.get(AlertChannel, channel_id)
        if channel is None:
            raise LookupError("channel not found")
        dedupe = f"test:{uuid.uuid4()}"
        row = AlertDelivery(
            tenant_id=tenant_id,
            finding_id=None,
            channel_id=channel.id,
            kind="test",
            dedupe=dedupe,
            status="queued",
            attempts=0,
            payload_summary=msg.text[:500],
            next_attempt_at=datetime.now(UTC),
        )
        session.add(row)
        await session.flush()
        delivery_id = row.id
        detached = _detach_channel(channel)

    async with httpx.AsyncClient() as client:
        await _send_outside_tx(
            tenant_id,
            _PendingSend(delivery_id, detached, msg),
            client,
            settings.alerts_max_attempts,
        )

    async with tenant_session(tenant_id) as session:
        row = await session.get(AlertDelivery, delivery_id)
        assert row is not None
        return row


async def tenants_with_due_retries() -> list[uuid.UUID]:
    """Tenants that have queued deliveries ready to retry (admin scan, no RLS)."""
    now = datetime.now(UTC)
    async with admin_session() as session:
        rows = (
            (
                await session.execute(
                    select(AlertDelivery.tenant_id)
                    .where(
                        AlertDelivery.status == "queued",
                        or_(
                            AlertDelivery.next_attempt_at.is_(None),
                            AlertDelivery.next_attempt_at <= now,
                        ),
                        AlertDelivery.kind != "rate_limit",
                    )
                    .distinct()
                )
            )
            .scalars()
            .all()
        )
        return list(rows)


async def retry_queued(tenant_id: uuid.UUID, client: httpx.AsyncClient) -> int:
    """Retry queued deliveries whose next_attempt_at is due."""
    settings = get_settings()
    now = datetime.now(UTC)
    pending: list[_PendingSend] = []
    async with tenant_session(tenant_id) as session:
        rows = (
            (
                await session.execute(
                    select(AlertDelivery).where(
                        AlertDelivery.status == "queued",
                        AlertDelivery.attempts < settings.alerts_max_attempts,
                        AlertDelivery.kind != "rate_limit",
                        or_(
                            AlertDelivery.next_attempt_at.is_(None),
                            AlertDelivery.next_attempt_at <= now,
                        ),
                    )
                )
            )
            .scalars()
            .all()
        )
        for row in rows:
            channel = await session.get(AlertChannel, row.channel_id)
            if channel is None or not channel.enabled:
                continue
            if row.finding_id:
                bundle = await _finding_bundle(session, row.finding_id)
                if bundle is None:
                    continue
                _snap, asset, finding = bundle
                msg = build_message(
                    title=finding.title,
                    severity=finding.severity,
                    risk_score=finding.risk_score,
                    module=finding.module,
                    category=finding.category,
                    asset=asset,
                    first_seen=finding.first_seen.isoformat() if finding.first_seen else None,
                    last_seen=finding.last_seen.isoformat() if finding.last_seen else None,
                    finding_id=str(finding.id),
                    kind=row.kind,
                )
            else:
                continue
            pending.append(_PendingSend(row.id, _detach_channel(channel), msg))

    for item in pending:
        await _send_outside_tx(tenant_id, item, client, settings.alerts_max_attempts)
    return len(pending)
