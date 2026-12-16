"""Identity Exposure API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.bus import commit_and_publish_changes
from koopa.core.models.enums import Role
from koopa.core.pipeline.processor import load_matcher, process_event
from koopa.modules.identity import service
from koopa.modules.identity.hudsonrock import make_client
from koopa.modules.identity.models import IdentityAuditEvent, IdentityExposure
from koopa.modules.identity.privacy import decrypt_reveal_field
from koopa.modules.identity.settings import get_identity_settings
from koopa.security import Principal

router = APIRouter(prefix="/v1/identity", tags=["identity"])

MAX_UPLOAD_MB = 32


class RevealOut(BaseModel):
    email: str | None = None
    username: str | None = None


class ImportResult(BaseModel):
    matched: int
    ignored: int
    duplicates: int
    exposures_created: int


def _sources_status() -> dict[str, bool]:
    settings = get_identity_settings()
    return {
        "hudsonrock": True,
        "stealer_import": True,
        "hibp": False,
        "github_secrets": settings.github_token is not None,
    }


@router.get("/status")
async def identity_status(_: Principal = Depends(require(Role.VIEWER))) -> dict[str, Any]:
    return {"sources": _sources_status()}


@router.post("/import", response_model=ImportResult, status_code=status.HTTP_201_CREATED)
async def import_stealer(
    request: Request,
    filename: str = Query("upload.txt", min_length=1, max_length=300),
    require_match: bool = Query(True),
    process: bool = Query(True, description="run pipeline on new exposures"),
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> ImportResult:
    """Import a stealer artefact. Send raw file bytes as the request body."""
    limit = MAX_UPLOAD_MB * 1024 * 1024
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "upload too large")
    matcher = await load_matcher(session)
    stats = await service.import_stealer_bytes(
        session,
        principal.tenant_id,
        bytes(buf),
        filename=filename,
        source="identity.api",
        matcher=matcher,
        require_match=require_match,
        emit_events=process,
    )
    if process and stats.events:
        results = []
        for ev in stats.events:
            results.append(await process_event(session, principal.tenant_id, ev, matcher))
        await commit_and_publish_changes(session, principal.tenant_id, results)
    else:
        await session.commit()
    return ImportResult(
        matched=stats.matched,
        ignored=stats.ignored,
        duplicates=stats.duplicates,
        exposures_created=stats.exposures_created,
    )


@router.get("/exposures")
async def list_exposures(
    category: str | None = None,
    person: str | None = Query(None, description="person_key from /people"),
    since: datetime | None = None,
    has_live_cookie: bool | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    filters = []
    if category:
        filters.append(IdentityExposure.category == category)
    if person:
        filters.append(IdentityExposure.person_key == person)
    if since:
        filters.append(IdentityExposure.observed_at >= since)
    if has_live_cookie is not None:
        filters.append(IdentityExposure.has_live_cookie == has_live_cookie)
    total = (
        await session.scalar(select(func.count()).select_from(IdentityExposure).where(*filters))
        or 0
    )
    rows = (
        (
            await session.execute(
                select(IdentityExposure)
                .where(*filters)
                .order_by(IdentityExposure.observed_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return {
        "total": total,
        "items": [service.exposure_out(r) for r in rows],
    }


@router.get("/exposures/{exposure_id}")
async def get_exposure(
    exposure_id: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    row = await session.get(IdentityExposure, exposure_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "exposure not found")
    return service.exposure_out(row)


@router.post("/exposures/{exposure_id}/reveal", response_model=RevealOut)
async def reveal_exposure(
    exposure_id: uuid.UUID,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> RevealOut:
    row = await session.get(IdentityExposure, exposure_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "exposure not found")
    email = username = None
    if row.email_cipher:
        session.add(
            IdentityAuditEvent(
                tenant_id=principal.tenant_id,
                exposure_id=row.id,
                api_key_id=principal.key_id,
                action="reveal_email",
            )
        )
        email = decrypt_reveal_field(row.email_cipher)
    if row.username_cipher:
        session.add(
            IdentityAuditEvent(
                tenant_id=principal.tenant_id,
                exposure_id=row.id,
                api_key_id=principal.key_id,
                action="reveal_username",
            )
        )
        username = decrypt_reveal_field(row.username_cipher)
    await session.commit()
    return RevealOut(email=email, username=username)


@router.get("/people")
async def list_people(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    q = (
        select(
            IdentityExposure.person_key,
            func.count().label("exposures"),
            func.max(IdentityExposure.observed_at).label("last_seen"),
            func.bool_or(IdentityExposure.has_live_cookie).label("has_live_cookie"),
        )
        .where(IdentityExposure.person_key.is_not(None))
        .group_by(IdentityExposure.person_key)
        .order_by(func.max(IdentityExposure.observed_at).desc())
    )
    sub = q.subquery()
    total = await session.scalar(select(func.count()).select_from(sub)) or 0
    rows = (await session.execute(q.limit(limit).offset(offset))).all()
    items = []
    for pk, count, last_seen, live in rows:
        sample = (
            await session.execute(
                select(IdentityExposure)
                .where(IdentityExposure.person_key == pk)
                .order_by(IdentityExposure.observed_at.desc())
                .limit(1)
            )
        ).scalar_one()
        items.append(
            {
                "person_key": pk,
                "display": sample.email_masked or sample.username_masked,
                "exposures": count,
                "last_seen": last_seen.isoformat() if last_seen else None,
                "has_live_cookie": bool(live),
                "categories": [],
            }
        )
    return {"total": total, "items": items}


@router.post("/check/hudsonrock")
async def check_hudsonrock(
    domain: str = Query(..., min_length=3, max_length=255),
    _: Principal = Depends(require(Role.ANALYST)),
) -> dict[str, Any]:
    client = make_client({})
    agg = await client.search_by_domain(domain)
    return {
        "domain": agg.domain,
        "total_compromised": agg.total,
        "employees": agg.employees,
        "third_party": agg.third_party,
        "stealer_families": agg.stealer_families,
    }
