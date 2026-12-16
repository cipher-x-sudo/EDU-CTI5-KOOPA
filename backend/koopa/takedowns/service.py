"""Takedown request lifecycle: create, approve, submit, mark, notes, rate limits."""

from __future__ import annotations

import logging
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.config import get_settings
from koopa.core.models import Asset, Finding, Tenant
from koopa.core.models.enums import FindingStatus
from koopa.db import admin_session
from koopa.takedowns.contacts import AbuseContact, RdapClient, discover_contacts
from koopa.takedowns.mail import send_takedown_email
from koopa.takedowns.models import (
    CONTACT_SOURCES,
    PROVIDER_KINDS,
    REASONS,
    SEND_MODES,
    STATUSES,
    TARGET_TYPES,
    TakedownEvent,
    TakedownRequest,
)
from koopa.takedowns.templates import evidence_summary_text, render_report

log = logging.getLogger("koopa.takedowns")

OPEN_STATUSES = ("draft", "approved", "submitted", "acknowledged")
ACTIVE_AFTER_SUBMIT = ("submitted", "acknowledged")
TERMINAL = ("taken_down", "rejected", "failed", "withdrawn")


class TakedownError(ValueError):
    pass


def new_reference() -> str:
    return f"KOOPA-TD-{secrets.token_hex(4).upper()}"


def _iso(dt: datetime | None) -> str:
    return dt.isoformat() if dt else ""


async def sender_identity(tenant_id: uuid.UUID) -> tuple[str, str, str]:
    """Return (tenant_name, sender_name, sender_email) with platform fallback."""
    settings = get_settings()
    async with admin_session() as s:
        tenant = await s.get(Tenant, tenant_id)
        if tenant is None:
            raise TakedownError("tenant not found")
        cfg = dict(tenant.settings or {})
        name = (cfg.get("contact_name") or "").strip() or settings.takedown_sender_name
        email = (cfg.get("contact_email") or "").strip() or settings.takedown_sender_email
        return tenant.name, name, email


def _infer_target(finding: Finding) -> tuple[str, str]:
    """Derive (target, target_type) from a finding."""
    m = finding.match or {}
    obs = str(m.get("observable") or "").strip()
    evidence = finding.evidence or {}
    if not obs:
        for key in ("url", "domain", "value", "target"):
            if evidence.get(key):
                obs = str(evidence[key])
                break
    if not obs:
        # Fall back to title token heuristics
        obs = finding.title.split("—")[-1].strip() if "—" in finding.title else finding.title
    cat = (finding.category or "").lower()
    if "url" in cat or obs.startswith("http"):
        return obs, "url"
    if "social" in cat or "profile" in cat:
        return obs, "social"
    if "app" in cat:
        return obs, "app"
    if "domain" in cat or "." in obs:
        return obs, "domain"
    return obs, "other"


def _build_evidence(finding: Finding, asset: Asset | None) -> dict[str, Any]:
    ev = dict(finding.evidence or {})
    m = finding.match or {}
    pack: dict[str, Any] = {
        "finding_title": finding.title,
        "category": finding.category,
        "module": finding.module,
        "risk_score": finding.risk_score,
        "risk_factors": finding.risk_factors or {},
        "match": m,
        "urls": list(ev.get("urls") or ([ev["url"]] if ev.get("url") else [])),
        "domains": list(ev.get("domains") or ([ev["domain"]] if ev.get("domain") else [])),
        "ips": list(ev.get("ips") or ([ev["ip"]] if ev.get("ip") else [])),
        "asset_value": asset.value if asset else m.get("asset_value"),
        "asset_type": asset.type if asset else m.get("asset_type"),
    }
    obs = m.get("observable")
    if obs and "." in str(obs) and "://" not in str(obs) and obs not in pack["domains"]:
        pack["domains"].append(obs)
    if obs and str(obs).startswith("http") and obs not in pack["urls"]:
        pack["urls"].append(obs)
    return pack


async def _append_event(
    session: AsyncSession,
    req: TakedownRequest,
    event_type: str,
    *,
    actor: str | None = None,
    details: dict[str, Any] | None = None,
) -> TakedownEvent:
    ev = TakedownEvent(
        tenant_id=req.tenant_id,
        takedown_id=req.id,
        event_type=event_type,
        actor=actor,
        details=details or {},
    )
    session.add(ev)
    await session.flush()
    return ev


async def assert_finding_guard(
    session: AsyncSession, tenant_id: uuid.UUID, finding_id: uuid.UUID
) -> tuple[Finding, Asset]:
    """Only allow takedowns for this tenant's findings that match a tenant asset."""
    finding = await session.get(Finding, finding_id)
    if finding is None or finding.tenant_id != tenant_id:
        raise TakedownError("finding not found")
    if finding.asset_id is None:
        raise TakedownError("finding has no matched asset; free-form takedowns are not allowed")
    asset = await session.get(Asset, finding.asset_id)
    if asset is None or asset.tenant_id != tenant_id:
        raise TakedownError("matched asset does not belong to this tenant")
    return finding, asset


async def create_from_finding(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    finding_id: uuid.UUID,
    reason: str,
    *,
    send_mode: str = "email",
    actor: str | None = None,
    abuse_contact: str | None = None,
    provider_kind: str | None = None,
    provider_name: str | None = None,
    contact_source: str | None = None,
    rdap: RdapClient | None = None,
) -> TakedownRequest:
    if reason not in REASONS:
        raise TakedownError(f"invalid reason: {reason}")
    if send_mode not in SEND_MODES:
        raise TakedownError(f"invalid send_mode: {send_mode}")

    finding, asset = await assert_finding_guard(session, tenant_id, finding_id)
    target, target_type = _infer_target(finding)
    if target_type not in TARGET_TYPES:
        target_type = "other"

    discovery = await discover_contacts(target, target_type, rdap=rdap)
    candidates = [c.as_dict() for c in discovery.ranked()]
    chosen: AbuseContact | None = None
    if abuse_contact:
        for c in discovery.ranked():
            if c.abuse_contact.lower() == abuse_contact.lower():
                chosen = c
                break
        if chosen is None:
            chosen = AbuseContact(
                provider_kind=provider_kind or "other",
                provider_name=provider_name or "manual",
                abuse_contact=abuse_contact,
                contact_source=contact_source or "manual",
                form_only="@" not in abuse_contact,
            )
    elif discovery.ranked():
        chosen = discovery.ranked()[0]

    if chosen is None:
        raise TakedownError("no abuse contact candidates found; supply abuse_contact manually")

    if chosen.provider_kind not in PROVIDER_KINDS:
        chosen.provider_kind = "other"
    if chosen.contact_source not in CONTACT_SOURCES:
        chosen.contact_source = "manual"

    # Form-only contacts force manual send mode
    effective_mode = "manual" if chosen.form_only or "@" not in chosen.abuse_contact else send_mode

    evidence = _build_evidence(finding, asset)
    tenant_name, sender_name, sender_email = await sender_identity(tenant_id)
    reference = new_reference()
    risk_bits = evidence.get("risk_factors") or {}
    risk_str = ", ".join(f"{k}={v}" for k, v in risk_bits.items() if not isinstance(v, dict))
    subject, body = render_report(
        reason,
        reference=reference,
        target=target,
        finding_title=finding.title,
        first_seen=_iso(finding.first_seen),
        last_seen=_iso(finding.last_seen),
        asset_value=str(evidence.get("asset_value") or ""),
        risk_factors=risk_str,
        evidence_summary=evidence_summary_text(evidence),
        sender_name=sender_name,
        sender_email=sender_email,
        tenant_name=tenant_name,
    )

    req = TakedownRequest(
        tenant_id=tenant_id,
        finding_id=finding.id,
        case_id=finding.case_id,
        reference=reference,
        target=target,
        target_type=target_type,
        reason=reason,
        provider_kind=chosen.provider_kind,
        provider_name=chosen.provider_name,
        abuse_contact=chosen.abuse_contact,
        contact_source=chosen.contact_source,
        send_mode=effective_mode,
        status="draft",
        report_subject=subject,
        report_body=body,
        candidates=candidates,
        evidence=evidence,
        created_by=actor,
    )
    session.add(req)
    await session.flush()
    await _append_event(
        session,
        req,
        "created",
        actor=actor,
        details={
            "candidates": len(candidates),
            "contact": chosen.abuse_contact,
            "send_mode": effective_mode,
        },
    )
    return req


async def approve(
    session: AsyncSession,
    req: TakedownRequest,
    *,
    actor: str | None = None,
) -> TakedownRequest:
    if req.status != "draft":
        raise TakedownError(f"cannot approve from status {req.status}")
    req.status = "approved"
    req.approved_by = actor
    await _append_event(session, req, "approved", actor=actor)
    return req


async def rate_limit_ok(session: AsyncSession, abuse_contact: str) -> bool:
    settings = get_settings()
    since = datetime.now(UTC) - timedelta(hours=1)
    count = await session.scalar(
        select(func.count())
        .select_from(TakedownEvent)
        .join(TakedownRequest, TakedownRequest.id == TakedownEvent.takedown_id)
        .where(
            TakedownRequest.abuse_contact == abuse_contact,
            TakedownEvent.event_type.in_(("submitted", "follow_up")),
            TakedownEvent.created_at >= since,
        )
    )
    return int(count or 0) < settings.takedown_rate_limit_per_hour


async def submit(
    session: AsyncSession,
    req: TakedownRequest,
    *,
    actor: str | None = None,
    dry_run: bool | None = None,
    force_manual: bool = False,
) -> TakedownRequest:
    if req.status not in ("approved", "draft"):
        # Allow submit only from approved; draft requires approve first.
        raise TakedownError(f"cannot submit from status {req.status}")
    if req.status == "draft":
        raise TakedownError("approval required before submit")
    if not await rate_limit_ok(session, req.abuse_contact):
        raise TakedownError("rate limit exceeded for this abuse contact")

    settings = get_settings()
    now = datetime.now(UTC)
    send_mode = "manual" if force_manual else req.send_mode
    result: dict[str, Any] = {"send_mode": send_mode}

    if send_mode == "email" and "@" in req.abuse_contact:
        _, _name, sender_email = await sender_identity(req.tenant_id)
        try:
            result = send_takedown_email(
                to_addr=req.abuse_contact,
                from_addr=sender_email,
                subject=req.report_subject,
                body=req.report_body,
                dry_run=dry_run,
            )
        except Exception as exc:
            req.status = "failed"
            await _append_event(
                session, req, "send_failed", actor=actor, details={"error": str(exc)}
            )
            raise TakedownError(f"send failed: {exc}") from exc
    else:
        # Manual: provide mailto / form link; analyst confirms send separately via mark submitted
        # but we still transition to submitted when they call /submit in manual mode.
        contact = req.abuse_contact
        if contact.startswith("http"):
            result["form_url"] = contact
        elif "@" in contact:
            result["mailto"] = (
                f"mailto:{quote(contact)}?subject={quote(req.report_subject)}"
                f"&body={quote(req.report_body[:1800])}"
            )
        result["status"] = "manual"
        if dry_run if dry_run is not None else settings.takedown_dry_run:
            result["dry_run"] = True
            log.info("TAKEDOWN DRY-RUN manual submit ref=%s to=%s", req.reference, contact)

    req.status = "submitted"
    req.submitted_at = now
    req.sla_due_at = now + timedelta(hours=settings.takedown_sla_hours)
    req.next_follow_up_at = now + timedelta(hours=settings.takedown_follow_up_hours)
    req.follow_up_count = 0
    req.down_streak = 0
    req.first_down_at = None
    req.last_check_status = None
    req.recheck_until = None
    req.next_check_at = now + timedelta(minutes=settings.takedown_liveness_minutes)
    await _append_event(session, req, "submitted", actor=actor, details=result)
    return req


async def mark_status(
    session: AsyncSession,
    req: TakedownRequest,
    status: str,
    *,
    actor: str | None = None,
    note: str | None = None,
) -> TakedownRequest:
    if status not in STATUSES:
        raise TakedownError(f"invalid status: {status}")
    if status == "draft":
        raise TakedownError("cannot mark back to draft")
    prev = req.status
    req.status = status
    if status in TERMINAL:
        req.resolved_at = datetime.now(UTC)
        req.next_follow_up_at = None
    details: dict[str, Any] = {"from": prev, "to": status}
    if note:
        details["note"] = note
    await _append_event(session, req, "status_changed", actor=actor, details=details)
    if status == "taken_down":
        finding = await session.get(Finding, req.finding_id)
        if finding and finding.status != FindingStatus.RESOLVED.value:
            finding.status = FindingStatus.RESOLVED.value
            await _append_event(
                session,
                req,
                "finding_resolved",
                actor=actor or "system",
                details={"finding_id": str(finding.id)},
            )
    return req


async def withdraw(
    session: AsyncSession,
    req: TakedownRequest,
    *,
    actor: str | None = None,
    note: str | None = None,
) -> TakedownRequest:
    if req.status in TERMINAL:
        raise TakedownError(f"already terminal: {req.status}")
    return await mark_status(session, req, "withdrawn", actor=actor, note=note)


async def add_note(
    session: AsyncSession,
    req: TakedownRequest,
    note: str,
    *,
    actor: str | None = None,
) -> TakedownEvent:
    return await _append_event(session, req, "note", actor=actor, details={"note": note})


def request_public(req: TakedownRequest) -> dict[str, Any]:
    return {
        "id": req.id,
        "finding_id": req.finding_id,
        "case_id": req.case_id,
        "reference": req.reference,
        "target": req.target,
        "target_type": req.target_type,
        "reason": req.reason,
        "provider_kind": req.provider_kind,
        "provider_name": req.provider_name,
        "abuse_contact": req.abuse_contact,
        "contact_source": req.contact_source,
        "send_mode": req.send_mode,
        "status": req.status,
        "report_subject": req.report_subject,
        "report_body": req.report_body,
        "candidates": req.candidates or [],
        "evidence": req.evidence or {},
        "sla_due_at": req.sla_due_at,
        "follow_up_count": req.follow_up_count,
        "next_follow_up_at": req.next_follow_up_at,
        "submitted_at": req.submitted_at,
        "resolved_at": req.resolved_at,
        "down_streak": req.down_streak,
        "next_check_at": req.next_check_at,
        "last_check_at": req.last_check_at,
        "last_check_status": req.last_check_status,
        "first_down_at": req.first_down_at,
        "recheck_until": req.recheck_until,
        "created_by": req.created_by,
        "approved_by": req.approved_by,
        "created_at": req.created_at,
        "updated_at": req.updated_at,
        "overdue": bool(
            req.sla_due_at
            and req.status in ACTIVE_AFTER_SUBMIT
            and req.sla_due_at < datetime.now(UTC)
        ),
    }


def event_public(ev: TakedownEvent) -> dict[str, Any]:
    return {
        "id": ev.id,
        "takedown_id": ev.takedown_id,
        "event_type": ev.event_type,
        "actor": ev.actor,
        "details": ev.details or {},
        "created_at": ev.created_at,
    }
