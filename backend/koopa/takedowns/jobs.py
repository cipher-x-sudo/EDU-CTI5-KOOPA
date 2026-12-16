"""Scheduler jobs: follow-ups, SLA overdue alerts, liveness verification."""

from __future__ import annotations

import hashlib
import logging
import socket
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.alerts.ssrf import UnsafeURL, validate_webhook_url
from koopa.bus import publish_finding_change
from koopa.config import get_settings
from koopa.core.models import Finding, Tenant
from koopa.core.models.enums import FindingStatus
from koopa.db import admin_session, tenant_session
from koopa.takedowns.mail import send_takedown_email
from koopa.takedowns.models import TakedownEvent, TakedownRequest
from koopa.takedowns.service import ACTIVE_AFTER_SUBMIT, _append_event, sender_identity

log = logging.getLogger("koopa.takedowns.jobs")


async def tick_takedowns() -> dict[str, int]:
    """Run follow-ups, SLA breaches, and liveness for every tenant."""
    counts = {"follow_ups": 0, "overdue": 0, "liveness": 0, "taken_down": 0, "reopened": 0}
    async with admin_session() as s:
        tenants = (await s.execute(select(Tenant.id))).scalars().all()
    for tid in tenants:
        publish_queue: list[tuple[uuid.UUID, str]] = []
        async with tenant_session(tid) as session:
            counts["follow_ups"] += await process_follow_ups(session, tid)
            overdue_ids = await process_sla_overdue(session, tid)
            counts["overdue"] += len(overdue_ids)
            for fid in overdue_ids:
                publish_queue.append((fid, "takedown_overdue"))
            live = await process_liveness(session, tid)
            counts["liveness"] += live["checked"]
            counts["taken_down"] += live["taken_down"]
            counts["reopened"] += live["reopened"]
            for fid in live.get("reopen_finding_ids") or []:
                publish_queue.append((fid, "reopened"))
        # Publish only after the tenant transaction has committed.
        for fid, kind in publish_queue:
            await publish_finding_change(tid, fid, kind)
    return counts


async def process_follow_ups(session: AsyncSession, _tenant_id: uuid.UUID) -> int:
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
    n = 0
    for req in rows:
        await _send_follow_up(session, req)
        n += 1
    return n


async def _send_follow_up(session: AsyncSession, req: TakedownRequest) -> None:
    settings = get_settings()
    candidates = list(req.candidates or [])
    escalated = None
    # Escalate to next candidate of a higher-rank kind when available
    current = (req.abuse_contact or "").lower()
    for c in candidates:
        contact = str(c.get("abuse_contact") or "")
        if contact.lower() == current:
            continue
        if c.get("form_only") and "@" not in contact:
            continue
        if "@" not in contact:
            continue
        # Prefer different provider_kind
        if c.get("provider_kind") != req.provider_kind:
            escalated = c
            break
    details: dict[str, Any] = {"follow_up_count": req.follow_up_count + 1}
    to_addr = req.abuse_contact
    if escalated:
        to_addr = str(escalated["abuse_contact"])
        req.abuse_contact = to_addr
        req.provider_kind = str(escalated.get("provider_kind") or req.provider_kind)
        req.provider_name = str(escalated.get("provider_name") or req.provider_name)
        req.contact_source = str(escalated.get("contact_source") or req.contact_source)
        details["escalated_to"] = to_addr
        details["provider"] = req.provider_name

    subject = f"Follow-up: {req.report_subject}"
    body = (
        f"This is follow-up #{req.follow_up_count + 1} regarding {req.reference}.\n\n"
        f"{req.report_body}"
    )
    if "@" in to_addr:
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
    else:
        details["skipped"] = "non-email contact"

    req.follow_up_count += 1
    if req.follow_up_count >= settings.takedown_max_follow_ups:
        req.next_follow_up_at = None
    else:
        req.next_follow_up_at = datetime.now(UTC) + timedelta(
            hours=settings.takedown_follow_up_hours
        )
    await _append_event(session, req, "follow_up", actor="system", details=details)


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
        # Idempotent: one sla_overdue event per calendar day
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


class LivenessProbe:
    """Injectable DNS + HTTP probe for tests."""

    def __init__(self, results: dict[str, dict[str, Any]] | None = None) -> None:
        self.results = results or {}
        self.calls: list[str] = []

    async def check(self, target: str) -> dict[str, Any]:
        self.calls.append(target)
        if target in self.results:
            return dict(self.results[target])
        return await check_liveness(target)


_probe: LivenessProbe | None = None


def set_liveness_probe(probe: LivenessProbe | None) -> None:
    global _probe
    _probe = probe


async def check_liveness(target: str) -> dict[str, Any]:
    """Return {up: bool, status, title_hash, detail} without storing response bodies."""
    settings = get_settings()
    host = target
    url = None
    if "://" in target:
        url = target
        host = urlparse(target).hostname or target
    elif target.startswith("www.") or "/" in target:
        url = f"https://{target}"
        host = urlparse(url).hostname or target

    dns_ok = False
    try:
        await __import__("asyncio").to_thread(socket.getaddrinfo, host, None)
        dns_ok = True
    except OSError as exc:
        return {"up": False, "status": "dns_fail", "detail": str(exc), "title_hash": None}

    if not url:
        # Domain-only: DNS success counts as up
        return {"up": dns_ok, "status": "dns_ok" if dns_ok else "dns_fail", "title_hash": None}

    try:
        # Reuse SSRF guard; allow http only when alerts_allow_http is set.
        safe = validate_webhook_url(url)
    except UnsafeURL as exc:
        # For liveness of known abuse targets we still need to check; if blocked,
        # fall back to DNS-only result.
        return {
            "up": dns_ok,
            "status": "ssrf_blocked",
            "detail": str(exc),
            "title_hash": None,
        }

    try:
        async with httpx.AsyncClient(
            timeout=settings.takedown_liveness_timeout,
            follow_redirects=True,
            verify=True,
        ) as client:
            resp = await client.get(safe)
            # Read a small prefix for title hashing only
            text = resp.text[:4000] if resp.text else ""
            title_hash = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:16]
            up = resp.status_code < 400
            return {
                "up": up,
                "status": f"http_{resp.status_code}",
                "title_hash": title_hash,
                "detail": None,
            }
    except Exception as exc:
        return {"up": False, "status": "http_error", "detail": str(exc), "title_hash": None}


async def process_liveness(session: AsyncSession, _tenant_id: uuid.UUID) -> dict[str, Any]:
    settings = get_settings()
    rows = (
        (
            await session.execute(
                select(TakedownRequest).where(
                    TakedownRequest.status.in_(("submitted", "acknowledged", "taken_down"))
                )
            )
        )
        .scalars()
        .all()
    )
    out: dict[str, Any] = {
        "checked": 0,
        "taken_down": 0,
        "reopened": 0,
        "reopen_finding_ids": [],
    }
    probe = _probe
    for req in rows:
        if probe:
            result = await probe.check(req.target)
        else:
            result = await check_liveness(req.target)
        out["checked"] += 1
        await _append_event(
            session,
            req,
            "liveness",
            actor="system",
            details={k: v for k, v in result.items() if k != "body"},
        )
        if req.status in ACTIVE_AFTER_SUBMIT:
            if result.get("up"):
                req.down_streak = 0
            else:
                req.down_streak += 1
                if req.down_streak >= settings.takedown_down_streak:
                    req.status = "taken_down"
                    req.resolved_at = datetime.now(UTC)
                    req.next_follow_up_at = None
                    finding = await session.get(Finding, req.finding_id)
                    if finding:
                        finding.status = FindingStatus.RESOLVED.value
                    await _append_event(
                        session,
                        req,
                        "taken_down_verified",
                        actor="system",
                        details={"down_streak": req.down_streak},
                    )
                    out["taken_down"] += 1
        elif req.status == "taken_down" and result.get("up"):
            # Reappear → reopen finding; caller publishes outbox after commit
            req.status = "submitted"
            req.resolved_at = None
            req.down_streak = 0
            req.next_follow_up_at = datetime.now(UTC) + timedelta(
                hours=settings.takedown_follow_up_hours
            )
            finding = await session.get(Finding, req.finding_id)
            if finding:
                finding.status = FindingStatus.IN_PROGRESS.value
                finding.last_seen = datetime.now(UTC)
            await _append_event(
                session,
                req,
                "reappeared",
                actor="system",
                details=result,
            )
            out["reopened"] += 1
            out["reopen_finding_ids"].append(req.finding_id)
    return out
