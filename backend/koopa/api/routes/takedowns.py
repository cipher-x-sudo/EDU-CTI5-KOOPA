"""Takedown engine API."""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.core.models.enums import Role
from koopa.security import Principal
from koopa.takedowns.contacts import discover_contacts
from koopa.takedowns.evidence import build_evidence_pack, evidence_text, evidence_zip_bytes
from koopa.takedowns.models import REASONS, SEND_MODES, STATUSES, TakedownEvent, TakedownRequest
from koopa.takedowns.service import (
    TakedownError,
    add_note,
    approve,
    create_from_finding,
    event_public,
    mark_status,
    request_public,
    submit,
    withdraw,
)

router = APIRouter(prefix="/v1/takedowns", tags=["takedowns"])

MarkStatus = Literal["acknowledged", "taken_down", "rejected", "failed", "submitted"]


class CreateIn(BaseModel):
    finding_id: uuid.UUID
    reason: str
    send_mode: str = "email"
    abuse_contact: str | None = None
    provider_kind: str | None = None
    provider_name: str | None = None
    contact_source: str | None = None


class NoteIn(BaseModel):
    note: str = Field(min_length=1, max_length=4000)


class MarkIn(BaseModel):
    status: MarkStatus
    note: str | None = None


def _actor(principal: Principal) -> str:
    return f"{principal.role.value}:{principal.key_id}"


def _err(exc: TakedownError) -> HTTPException:
    return HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))


async def _public(session: AsyncSession, req: TakedownRequest) -> dict:
    """Refresh after flush so onupdate columns are loaded in the async context."""
    await session.refresh(req)
    return request_public(req)


@router.get("/contacts")
async def preview_contacts(
    target: str = Query(..., min_length=1),
    target_type: str = Query("domain"),
    _: Principal = Depends(require(Role.VIEWER)),
) -> dict[str, Any]:
    result = await discover_contacts(target, target_type)
    return {
        "target": result.target,
        "target_type": result.target_type,
        "candidates": [c.as_dict() for c in result.ranked()],
    }


@router.get("")
async def list_takedowns(
    status_filter: str | None = Query(None, alias="status"),
    finding_id: uuid.UUID | None = None,
    overdue: bool | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    q = select(TakedownRequest)
    if status_filter:
        if status_filter not in STATUSES:
            raise HTTPException(422, f"invalid status: {status_filter}")
        q = q.where(TakedownRequest.status == status_filter)
    if finding_id:
        q = q.where(TakedownRequest.finding_id == finding_id)
    total = await session.scalar(select(func.count()).select_from(q.subquery()))
    rows = (
        (
            await session.execute(
                q.order_by(TakedownRequest.created_at.desc()).limit(limit).offset(offset)
            )
        )
        .scalars()
        .all()
    )
    items = [request_public(r) for r in rows]
    if overdue is True:
        items = [i for i in items if i.get("overdue")]
    elif overdue is False:
        items = [i for i in items if not i.get("overdue")]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_takedown(
    body: CreateIn,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    if body.reason not in REASONS:
        raise HTTPException(422, f"invalid reason: {body.reason}")
    if body.send_mode not in SEND_MODES:
        raise HTTPException(422, f"invalid send_mode: {body.send_mode}")
    try:
        req = await create_from_finding(
            session,
            principal.tenant_id,
            body.finding_id,
            body.reason,
            send_mode=body.send_mode,
            actor=_actor(principal),
            abuse_contact=body.abuse_contact,
            provider_kind=body.provider_kind,
            provider_name=body.provider_name,
            contact_source=body.contact_source,
        )
    except TakedownError as exc:
        raise _err(exc) from exc
    return await _public(session, req)


@router.get("/{takedown_id}")
async def get_takedown(
    takedown_id: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    req = await session.get(TakedownRequest, takedown_id)
    if req is None:
        raise HTTPException(404, "takedown not found")
    events = (
        (
            await session.execute(
                select(TakedownEvent)
                .where(TakedownEvent.takedown_id == req.id)
                .order_by(TakedownEvent.created_at.asc())
            )
        )
        .scalars()
        .all()
    )
    out = request_public(req)
    out["events"] = [event_public(e) for e in events]
    return out


@router.post("/{takedown_id}/approve")
async def approve_takedown(
    takedown_id: uuid.UUID,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    req = await session.get(TakedownRequest, takedown_id)
    if req is None:
        raise HTTPException(404, "takedown not found")
    try:
        await approve(session, req, actor=_actor(principal))
    except TakedownError as exc:
        raise _err(exc) from exc
    return await _public(session, req)


@router.post("/{takedown_id}/submit")
async def submit_takedown(
    takedown_id: uuid.UUID,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    req = await session.get(TakedownRequest, takedown_id)
    if req is None:
        raise HTTPException(404, "takedown not found")
    try:
        await submit(session, req, actor=_actor(principal))
    except TakedownError as exc:
        raise _err(exc) from exc
    return await _public(session, req)


@router.post("/{takedown_id}/mark")
async def mark_takedown(
    takedown_id: uuid.UUID,
    body: MarkIn,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    req = await session.get(TakedownRequest, takedown_id)
    if req is None:
        raise HTTPException(404, "takedown not found")
    try:
        await mark_status(session, req, body.status, actor=_actor(principal), note=body.note)
    except TakedownError as exc:
        raise _err(exc) from exc
    return await _public(session, req)


@router.post("/{takedown_id}/withdraw")
async def withdraw_takedown(
    takedown_id: uuid.UUID,
    body: NoteIn | None = None,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    req = await session.get(TakedownRequest, takedown_id)
    if req is None:
        raise HTTPException(404, "takedown not found")
    try:
        await withdraw(session, req, actor=_actor(principal), note=body.note if body else None)
    except TakedownError as exc:
        raise _err(exc) from exc
    return await _public(session, req)


@router.post("/{takedown_id}/notes")
async def note_takedown(
    takedown_id: uuid.UUID,
    body: NoteIn,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    req = await session.get(TakedownRequest, takedown_id)
    if req is None:
        raise HTTPException(404, "takedown not found")
    ev = await add_note(session, req, body.note, actor=_actor(principal))
    return event_public(ev)


@router.get("/{takedown_id}/evidence")
async def get_evidence(
    takedown_id: uuid.UUID,
    format: Literal["json", "txt", "zip"] = "json",
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> Any:
    req = await session.get(TakedownRequest, takedown_id)
    if req is None:
        raise HTTPException(404, "takedown not found")
    events = (
        (
            await session.execute(
                select(TakedownEvent)
                .where(TakedownEvent.takedown_id == req.id)
                .order_by(TakedownEvent.created_at.asc())
            )
        )
        .scalars()
        .all()
    )
    pack = build_evidence_pack(req, list(events))
    if format == "json":
        return pack
    if format == "txt":
        return Response(content=evidence_text(pack), media_type="text/plain")
    png: bytes | None = None
    target = str(req.target or "")
    if target.startswith(("http://", "https://")):
        try:
            from koopa.modules.triage import screenshot as shot

            png = await shot.capture_screenshot(target)
        except Exception:
            png = None
    data = evidence_zip_bytes(pack, screenshot=png)
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{req.reference}.zip"'},
    )
