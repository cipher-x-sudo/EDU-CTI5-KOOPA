"""Evaluate rules and record/send deliveries (idempotent, with retries and rate limits)."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.alerts.channels import AlertMessage, build_message, deliver
from koopa.alerts.matching import FindingSnapshot, rule_matches
from koopa.alerts.models import AlertChannel, AlertDelivery, AlertRule
from koopa.config import get_settings
from koopa.core.models import Asset, Finding
from koopa.db import tenant_session

log = logging.getLogger("koopa.alerts")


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
    # unique, preserve order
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
    summary: str = "",
) -> AlertDelivery | None:
    """Insert idempotent delivery row; return None if already present."""
    stmt = (
        insert(AlertDelivery)
        .values(
            tenant_id=tenant_id,
            finding_id=finding_id,
            channel_id=channel_id,
            kind=kind,
            status="queued",
            attempts=0,
            payload_summary=summary[:2000],
        )
        .on_conflict_do_nothing(constraint="uq_alert_deliveries_idempotent")
        .returning(AlertDelivery)
    )
    row = (await session.execute(stmt)).scalar_one_or_none()
    return row


async def rate_limited(session: AsyncSession, channel_id: uuid.UUID) -> bool:
    settings = get_settings()
    since = datetime.now(UTC) - timedelta(minutes=1)
    n = await session.scalar(
        select(func.count())
        .select_from(AlertDelivery)
        .where(
            AlertDelivery.channel_id == channel_id,
            AlertDelivery.status == "sent",
            AlertDelivery.sent_at >= since,
        )
    )
    return (n or 0) >= settings.alerts_rate_limit_per_minute


async def process_finding_change(
    tenant_id: uuid.UUID,
    finding_id: uuid.UUID,
    kind: str,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> list[AlertDelivery]:
    """Match rules and deliver (or queue retries). Called by the notifier."""
    settings = get_settings()
    own_client = http_client is None
    client = http_client or httpx.AsyncClient()
    results: list[AlertDelivery] = []
    try:
        async with tenant_session(tenant_id) as session:
            bundle = await _finding_bundle(session, finding_id)
            if bundle is None:
                return []
            snap, asset, finding = bundle
            channel_ids = await matching_channel_ids(session, snap, kind)
            if not channel_ids:
                return []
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
                kind=kind,
            )
            channels = {
                c.id: c
                for c in (
                    await session.execute(
                        select(AlertChannel).where(
                            AlertChannel.id.in_(channel_ids), AlertChannel.enabled.is_(True)
                        )
                    )
                )
                .scalars()
                .all()
            }
            overflow: list[AlertChannel] = []
            for cid in channel_ids:
                channel = channels.get(cid)
                if channel is None:
                    continue
                if await rate_limited(session, cid):
                    overflow.append(channel)
                    continue
                row = await ensure_delivery_row(
                    session, tenant_id, finding.id, cid, kind, msg.text[:500]
                )
                if row is None:
                    continue  # already delivered / queued for this (finding, channel, kind)
                results.append(row)
                await _attempt_send(
                    session, channel, row, msg, client, settings.alerts_max_attempts
                )

            if overflow:
                await _send_rate_limit_summary(
                    session, tenant_id, overflow, kind, msg, client, settings.alerts_max_attempts
                )
        return results
    finally:
        if own_client:
            await client.aclose()


async def _attempt_send(
    session: AsyncSession,
    channel: AlertChannel,
    row: AlertDelivery,
    msg: AlertMessage,
    client: httpx.AsyncClient,
    max_attempts: int,
) -> None:
    row.attempts = (row.attempts or 0) + 1
    try:
        await deliver(channel, msg, client)
        row.status = "sent"
        row.sent_at = datetime.now(UTC)
        row.last_error = None
    except Exception as exc:
        row.last_error = str(exc)[:2000]
        if row.attempts >= max_attempts:
            row.status = "failed"
            log.warning("alert delivery %s failed permanently: %s", row.id, exc)
        else:
            row.status = "queued"
            log.info("alert delivery %s attempt %s failed: %s", row.id, row.attempts, exc)


async def _send_rate_limit_summary(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    channels: list[AlertChannel],
    kind: str,
    msg: AlertMessage,
    client: httpx.AsyncClient,
    max_attempts: int,
) -> None:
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
    summary.text = (
        f"KOOPA suppressed further {kind} alerts this minute (rate limit).\n"
        f"Latest: {msg.title} ({msg.severity})\n{msg.finding_url}"
    )
    for channel in channels:
        # one summary per channel per minute bucket via kind=rate_limit + null finding
        # use a synthetic finding_id uniqueness: allow multiple rate_limit with finding_id null
        # UniqueConstraint includes finding_id — NULLs are distinct in PostgreSQL unique indexes
        # so insert a suppressed row for the original finding and send one summary delivery
        row = AlertDelivery(
            tenant_id=tenant_id,
            finding_id=None,
            channel_id=channel.id,
            kind="rate_limit",
            status="queued",
            attempts=0,
            payload_summary=summary.text[:500],
        )
        session.add(row)
        await session.flush()
        await _attempt_send(session, channel, row, summary, client, max_attempts)


async def send_test(tenant_id: uuid.UUID, channel_id: uuid.UUID) -> AlertDelivery:
    async with tenant_session(tenant_id) as session:
        channel = await session.get(AlertChannel, channel_id)
        if channel is None:
            raise LookupError("channel not found")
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
        row = AlertDelivery(
            tenant_id=tenant_id,
            finding_id=None,
            channel_id=channel.id,
            kind="test",
            status="queued",
            attempts=0,
            payload_summary=msg.text[:500],
        )
        session.add(row)
        await session.flush()
        async with httpx.AsyncClient() as client:
            await _attempt_send(
                session, channel, row, msg, client, get_settings().alerts_max_attempts
            )
        await session.flush()
        return row


async def retry_queued(tenant_id: uuid.UUID, client: httpx.AsyncClient) -> int:
    """Retry queued deliveries that have remaining attempts."""
    settings = get_settings()
    n = 0
    async with tenant_session(tenant_id) as session:
        rows = (
            (
                await session.execute(
                    select(AlertDelivery).where(
                        AlertDelivery.status == "queued",
                        AlertDelivery.attempts < settings.alerts_max_attempts,
                        AlertDelivery.kind != "rate_limit",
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
                snap, asset, finding = bundle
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
            wait = 2 ** max(row.attempts, 1)
            created = row.created_at
            if created is not None:
                if created.tzinfo is None:
                    created = created.replace(tzinfo=UTC)
                if datetime.now(UTC) < created + timedelta(seconds=wait):
                    continue
            await _attempt_send(session, channel, row, msg, client, settings.alerts_max_attempts)
            n += 1
    return n
