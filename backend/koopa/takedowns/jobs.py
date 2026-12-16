"""Scheduler jobs: follow-ups, SLA overdue alerts, liveness verification."""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.bus import publish_finding_change
from koopa.config import get_settings
from koopa.core.models import Finding, Tenant
from koopa.core.models.enums import FindingStatus
from koopa.db import admin_session, tenant_session
from koopa.takedowns.liveness import check_liveness
from koopa.takedowns.mail import send_takedown_email
from koopa.takedowns.models import TakedownEvent, TakedownRequest
from koopa.takedowns.service import (
    ACTIVE_AFTER_SUBMIT,
    _append_event,
    rate_limit_ok,
    sender_identity,
)

log = logging.getLogger("koopa.takedowns.jobs")


@dataclass
class _DueCheck:
    id: uuid.UUID
    target: str
    status: str
    last_check_status: str | None
    down_streak: int
    first_down_at: datetime | None
    finding_id: uuid.UUID


class LivenessProbe:
    """Injectable probe for tests: maps target → result dict with outcome."""

    def __init__(self, results: dict[str, dict[str, Any]] | None = None) -> None:
        self.results = results or {}
        self.calls: list[str] = []

    async def check(self, target: str) -> dict[str, Any]:
        self.calls.append(target)
        if target in self.results:
            out = dict(self.results[target])
            if "outcome" not in out and "up" in out:
                out["outcome"] = "up" if out["up"] else "down"
            return out
        return await check_liveness(target)


_probe: LivenessProbe | None = None


def set_liveness_probe(probe: LivenessProbe | None) -> None:
    global _probe
    _probe = probe


async def tick_takedowns() -> dict[str, int]:
    """Run follow-ups, SLA breaches, and liveness for every tenant."""
    counts = {
        "follow_ups": 0,
        "follow_up_due": 0,
        "overdue": 0,
        "liveness": 0,
        "taken_down": 0,
        "reopened": 0,
    }
    async with admin_session() as s:
        tenants = (await s.execute(select(Tenant.id))).scalars().all()
    for tid in tenants:
        publish_queue: list[tuple[uuid.UUID, str]] = []
        async with tenant_session(tid) as session:
            fu = await process_follow_ups(session, tid)
            counts["follow_ups"] += fu["sent"]
            counts["follow_up_due"] += fu["due_events"]
            for fid in fu["alert_finding_ids"]:
                publish_queue.append((fid, "takedown_follow_up"))
            overdue_ids = await process_sla_overdue(session, tid)
            counts["overdue"] += len(overdue_ids)
            for fid in overdue_ids:
                publish_queue.append((fid, "takedown_overdue"))
        # Liveness: HTTP outside any open tenant transaction
        live = await process_liveness(tid)
        counts["liveness"] += live["checked"]
        counts["taken_down"] += live["taken_down"]
        counts["reopened"] += live["reopened"]
        for fid in live.get("reopen_finding_ids") or []:
            publish_queue.append((fid, "reopened"))
        for fid, kind in publish_queue:
            await publish_finding_change(tid, fid, kind)
    return counts


async def process_follow_ups(session: AsyncSession, _tenant_id: uuid.UUID) -> dict[str, Any]:
    settings = get_settings()
    now = datetime.now(UTC)
    rows = (
        (
            await session.execute(
                select(TakedownRequest).where(
                    TakedownRequest.status.in_(ACTIVE_AFTER_SUBMIT),
                    TakedownRequest.next_follow_up_at.is_not(None),
                    TakedownRequest.next_follow_up_at <= now,
                    TakedownRequest.follow_up_count < settings.takedown_max_follow_ups,
                )
            )
        )
        .scalars()
        .all()
    )
    out = {"sent": 0, "due_events": 0, "alert_finding_ids": []}
    for req in rows:
        result = await _send_follow_up(session, req)
        if result == "sent":
            out["sent"] += 1
        elif result == "due":
            out["due_events"] += 1
            out["alert_finding_ids"].append(req.finding_id)
    return out


def _schedule_follow_up_retry(req: TakedownRequest) -> None:
    """Push next_follow_up_at without incrementing the count (failed / rate-limited send)."""
    settings = get_settings()
    # Short retry: 1 hour, or half the normal interval, whichever is smaller
    hours = min(1.0, max(0.25, settings.takedown_follow_up_hours / 2))
    req.next_follow_up_at = datetime.now(UTC) + timedelta(hours=hours)


def _advance_follow_up(req: TakedownRequest) -> None:
    settings = get_settings()
    req.follow_up_count += 1
    if req.follow_up_count >= settings.takedown_max_follow_ups:
        req.next_follow_up_at = None
    else:
        req.next_follow_up_at = datetime.now(UTC) + timedelta(
            hours=settings.takedown_follow_up_hours
        )


async def _send_follow_up(session: AsyncSession, req: TakedownRequest) -> str:
    """Return 'sent' | 'due' | 'skipped'."""
    candidates = list(req.candidates or [])
    escalated = None
    current = (req.abuse_contact or "").lower()
    for c in candidates:
        contact = str(c.get("abuse_contact") or "")
        if contact.lower() == current:
            continue
        if c.get("form_only") and "@" not in contact:
            continue
        if "@" not in contact:
            continue
        if c.get("provider_kind") != req.provider_kind:
            escalated = c
            break

    details: dict[str, Any] = {"follow_up_number": req.follow_up_count + 1}
    to_addr = req.abuse_contact
    if escalated:
        to_addr = str(escalated["abuse_contact"])
        details["escalated_to"] = to_addr
        details["provider"] = escalated.get("provider_name")

    # Manual mode: never auto-email; notify via event + alert
    if req.send_mode == "manual" or "@" not in (to_addr or ""):
        details["send_mode"] = req.send_mode
        details["contact"] = to_addr
        await _append_event(session, req, "follow_up_due", actor="system", details=details)
        if escalated:
            req.abuse_contact = to_addr
            req.provider_kind = str(escalated.get("provider_kind") or req.provider_kind)
            req.provider_name = str(escalated.get("provider_name") or req.provider_name)
            req.contact_source = str(escalated.get("contact_source") or req.contact_source)
        _advance_follow_up(req)
        return "due"

    if not await rate_limit_ok(session, to_addr):
        details["error"] = "rate_limit"
        await _append_event(session, req, "follow_up_deferred", actor="system", details=details)
        _schedule_follow_up_retry(req)
        return "skipped"

    subject = f"Follow-up: {req.report_subject}"
    body = (
        f"This is follow-up #{req.follow_up_count + 1} regarding {req.reference}.\n\n"
        f"{req.report_body}"
    )
    _, _, sender_email = await sender_identity(req.tenant_id)
    try:
        result = send_takedown_email(
            to_addr=to_addr,
            from_addr=sender_email,
            subject=subject,
            body=body,
        )
        details.update(result)
    except Exception as exc:
        details["error"] = str(exc)
        log.warning("follow-up send failed for %s: %s", req.reference, exc)
        await _append_event(session, req, "follow_up_failed", actor="system", details=details)
        _schedule_follow_up_retry(req)
        return "skipped"

    if escalated:
        req.abuse_contact = to_addr
        req.provider_kind = str(escalated.get("provider_kind") or req.provider_kind)
        req.provider_name = str(escalated.get("provider_name") or req.provider_name)
        req.contact_source = str(escalated.get("contact_source") or req.contact_source)
    _advance_follow_up(req)
    await _append_event(session, req, "follow_up", actor="system", details=details)
    return "sent"


async def process_sla_overdue(session: AsyncSession, _tenant_id: uuid.UUID) -> list[uuid.UUID]:
    """Record SLA breach events; return finding IDs to publish as takedown_overdue."""
    now = datetime.now(UTC)
    rows = (
        (
            await session.execute(
                select(TakedownRequest).where(
                    TakedownRequest.status.in_(ACTIVE_AFTER_SUBMIT),
                    TakedownRequest.sla_due_at.is_not(None),
                    TakedownRequest.sla_due_at < now,
                )
            )
        )
        .scalars()
        .all()
    )
    finding_ids: list[uuid.UUID] = []
    day = now.strftime("%Y%m%d")
    for req in rows:
        prior = (
            (
                await session.execute(
                    select(TakedownEvent).where(
                        TakedownEvent.takedown_id == req.id,
                        TakedownEvent.event_type == "sla_overdue",
                    )
                )
            )
            .scalars()
            .all()
        )
        if any((e.details or {}).get("day") == day for e in prior):
            continue
        await _append_event(
            session,
            req,
            "sla_overdue",
            actor="system",
            details={
                "day": day,
                "sla_due_at": req.sla_due_at.isoformat() if req.sla_due_at else None,
            },
        )
        finding_ids.append(req.finding_id)
    return finding_ids


async def _load_due_checks(session: AsyncSession) -> list[_DueCheck]:
    now = datetime.now(UTC)
    rows = (
        (
            await session.execute(
                select(TakedownRequest).where(
                    or_(
                        TakedownRequest.status.in_(ACTIVE_AFTER_SUBMIT),
                        TakedownRequest.status == "taken_down",
                    ),
                    or_(
                        TakedownRequest.next_check_at.is_(None),
                        TakedownRequest.next_check_at <= now,
                    ),
                )
            )
        )
        .scalars()
        .all()
    )
    due: list[_DueCheck] = []
    for req in rows:
        if req.status == "taken_down" and req.recheck_until is not None and req.recheck_until < now:
            # Stop rechecking
            req.next_check_at = None
            continue
        due.append(
            _DueCheck(
                id=req.id,
                target=req.target,
                status=req.status,
                last_check_status=req.last_check_status,
                down_streak=req.down_streak,
                first_down_at=req.first_down_at,
                finding_id=req.finding_id,
            )
        )
    return due


def _next_check_after(status: str, now: datetime | None = None) -> datetime:
    settings = get_settings()
    now = now or datetime.now(UTC)
    if status == "taken_down":
        return now + timedelta(hours=settings.takedown_recheck_hours)
    return now + timedelta(minutes=settings.takedown_liveness_minutes)


async def _apply_one_result(
    session: AsyncSession,
    due: _DueCheck,
    result: dict[str, Any],
    out: dict[str, Any],
) -> None:
    settings = get_settings()
    req = await session.get(TakedownRequest, due.id)
    if req is None:
        return
    now = datetime.now(UTC)
    outcome = result.get("outcome") or ("up" if result.get("up") else "down")
    prev = req.last_check_status
    req.last_check_at = now
    req.last_check_status = outcome
    req.next_check_at = _next_check_after(req.status, now)
    out["checked"] += 1

    # Timeline: only on outcome transitions (and terminal events)
    if prev != outcome:
        await _append_event(
            session,
            req,
            "liveness_changed",
            actor="system",
            details={
                "from": prev,
                "to": outcome,
                "status": result.get("status"),
                "detail": result.get("detail"),
            },
        )

    if req.status in ACTIVE_AFTER_SUBMIT:
        if outcome == "up":
            req.down_streak = 0
            req.first_down_at = None
        elif outcome == "down":
            if req.first_down_at is None:
                req.first_down_at = now
            req.down_streak += 1
            span_ok = (now - req.first_down_at) >= timedelta(
                hours=settings.takedown_down_span_hours
            )
            if req.down_streak >= settings.takedown_down_streak and span_ok:
                req.status = "taken_down"
                req.resolved_at = now
                req.next_follow_up_at = None
                req.recheck_until = now + timedelta(days=settings.takedown_recheck_days)
                req.next_check_at = _next_check_after("taken_down", now)
                finding = await session.get(Finding, req.finding_id)
                if finding:
                    finding.status = FindingStatus.RESOLVED.value
                await _append_event(
                    session,
                    req,
                    "taken_down_verified",
                    actor="system",
                    details={
                        "down_streak": req.down_streak,
                        "first_down_at": req.first_down_at.isoformat(),
                    },
                )
                out["taken_down"] += 1
        # unknown: do not change streak / first_down_at
    elif req.status == "taken_down" and outcome == "up":
        req.status = "submitted"
        req.resolved_at = None
        req.down_streak = 0
        req.first_down_at = None
        req.recheck_until = None
        req.next_follow_up_at = now + timedelta(hours=settings.takedown_follow_up_hours)
        req.next_check_at = _next_check_after("submitted", now)
        finding = await session.get(Finding, req.finding_id)
        if finding:
            finding.status = FindingStatus.IN_PROGRESS.value
            finding.last_seen = now
        await _append_event(
            session,
            req,
            "reappeared",
            actor="system",
            details={k: v for k, v in result.items() if k != "body"},
        )
        out["reopened"] += 1
        out["reopen_finding_ids"].append(req.finding_id)


async def process_liveness(tenant_id: uuid.UUID) -> dict[str, Any]:
    """Load due rows, probe outside the DB TX, then write results in a short TX."""
    settings = get_settings()
    async with tenant_session(tenant_id) as session:
        due = await _load_due_checks(session)

    out: dict[str, Any] = {
        "checked": 0,
        "taken_down": 0,
        "reopened": 0,
        "reopen_finding_ids": [],
    }
    if not due:
        return out

    probe = _probe
    sem = asyncio.Semaphore(max(1, settings.takedown_liveness_concurrency))

    async def _check(item: _DueCheck) -> tuple[_DueCheck, dict[str, Any]]:
        async with sem:
            if probe:
                result = await probe.check(item.target)
            else:
                result = await check_liveness(item.target)
            return item, result

    pairs = await asyncio.gather(*(_check(d) for d in due))

    async with tenant_session(tenant_id) as session:
        for item, result in pairs:
            await _apply_one_result(session, item, result, out)
    return out
