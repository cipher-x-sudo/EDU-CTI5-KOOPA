"""Attack Surface API (`/v1/surface`)."""

from __future__ import annotations

import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.core.models import Asset
from koopa.core.models.enums import Role
from koopa.modules.surface import service
from koopa.modules.surface.authz import ATTESTATION
from koopa.modules.surface.binaries import probe_binaries
from koopa.modules.surface.email_security import DnspythonResolver, audit_domain
from koopa.modules.surface.kev import KevClient
from koopa.modules.surface.models import SurfaceExposure, SurfaceHost, SurfaceService
from koopa.modules.surface.settings import get_surface_settings
from koopa.security import Principal

router = APIRouter(prefix="/v1/surface", tags=["surface"])


class AuthorizeIn(BaseModel):
    attestation: str = Field(..., min_length=10, max_length=2000)


class ScanRequest(BaseModel):
    collectors: list[str] | None = None


@router.get("/status")
async def surface_status(_: Principal = Depends(require(Role.VIEWER))) -> dict[str, Any]:
    settings = get_surface_settings()
    binaries = await probe_binaries(settings)
    kev_age = None
    try:
        catalog = await KevClient(settings).fetch()
        kev_age = int(time.time() - catalog.fetched_at)
    except Exception:
        kev_age = None
    return {
        "binaries": binaries,
        "kev_cache_age_seconds": kev_age,
        "attestation_required": ATTESTATION,
    }


@router.get("/inventory")
async def inventory(
    stale: bool | None = None,
    root_domain: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    filters = []
    if stale is not None:
        filters.append(SurfaceHost.stale == stale)
    if root_domain:
        filters.append(SurfaceHost.root_domain == root_domain.lower())
    total = await session.scalar(select(func.count()).select_from(SurfaceHost).where(*filters)) or 0
    hosts = (
        (
            await session.execute(
                select(SurfaceHost)
                .where(*filters)
                .order_by(SurfaceHost.last_seen.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return {"total": total, "items": [service.host_out(h) for h in hosts]}


@router.get("/exposures")
async def list_exposures(
    category: str | None = None,
    host_id: uuid.UUID | None = None,
    kev: bool | None = None,
    epss_min: float | None = Query(None, ge=0.0, le=1.0),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    filters = []
    if category:
        filters.append(SurfaceExposure.category == category)
    if host_id:
        filters.append(SurfaceExposure.host_id == host_id)
    if kev is not None:
        filters.append(SurfaceExposure.in_kev == kev)
    if epss_min is not None:
        filters.append(SurfaceExposure.epss >= epss_min)
    total = (
        await session.scalar(select(func.count()).select_from(SurfaceExposure).where(*filters)) or 0
    )
    rows = (
        (
            await session.execute(
                select(SurfaceExposure)
                .where(*filters)
                .order_by(SurfaceExposure.observed_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return {"total": total, "items": [service.exposure_out(r) for r in rows]}


@router.get("/hosts/{host_id}")
async def get_host(
    host_id: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    host = await session.get(SurfaceHost, host_id)
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "host not found")
    services = (
        (await session.execute(select(SurfaceService).where(SurfaceService.host_id == host_id)))
        .scalars()
        .all()
    )
    exposures = (
        (await session.execute(select(SurfaceExposure).where(SurfaceExposure.host_id == host_id)))
        .scalars()
        .all()
    )
    asset = None
    if host.matched_asset_id:
        a = await session.get(Asset, host.matched_asset_id)
        if a:
            asset = service.asset_scan_status(a)
    return {
        "host": service.host_out(host),
        "services": [service.service_out(s) for s in services],
        "exposures": [service.exposure_out(e) for e in exposures],
        "asset": asset,
    }


@router.post("/assets/{asset_id}/authorize", status_code=status.HTTP_201_CREATED)
async def authorize_scan(
    asset_id: uuid.UUID,
    body: AuthorizeIn,
    principal: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    try:
        ev = await service.authorize_asset(
            session,
            principal.tenant_id,
            asset_id,
            principal.key_id,
            body.attestation,
            principal.user_id,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    await session.flush()
    asset = await session.get(Asset, asset_id)
    return {
        "audit_id": str(ev.id),
        "asset": service.asset_scan_status(asset) if asset else None,
    }


@router.post("/assets/{asset_id}/revoke", status_code=status.HTTP_201_CREATED)
async def revoke_scan(
    asset_id: uuid.UUID,
    principal: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    try:
        ev = await service.revoke_asset(
            session,
            principal.tenant_id,
            asset_id,
            principal.key_id,
            principal.user_id,
        )
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    await session.flush()
    asset = await session.get(Asset, asset_id)
    return {
        "audit_id": str(ev.id),
        "asset": service.asset_scan_status(asset) if asset else None,
    }


@router.post("/scan")
async def queue_scan(
    body: ScanRequest | None = None,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    """Request on-demand collectors (authorised assets only for active collectors)."""
    from koopa.collectors import registry
    from koopa.core.models import Asset

    rows = (
        (await session.execute(select(Asset).where(Asset.tenant_id == principal.tenant_id)))
        .scalars()
        .all()
    )
    assets = [
        {
            "id": str(a.id),
            "type": a.type,
            "value": a.value,
            "criticality": a.criticality,
            "attributes": a.attributes or {},
        }
        for a in rows
    ]
    names = (body.collectors if body else None) or [
        "surface.subdomains",
        "surface.http-probe",
        "surface.vuln-scan",
        "surface.email-security",
        "surface.tls-cert",
    ]
    queued = [n for n in names if n in registry()]
    return {
        "queued": queued,
        "tenant_id": str(principal.tenant_id),
        "note": "Run via scheduler/worker; active collectors require scan_authorized assets",
        "authorized_assets": sum(
            1 for a in assets if (a.get("attributes") or {}).get("scan_authorized")
        ),
    }


@router.get("/email-security")
async def email_security_preview(
    domain: str = Query(..., min_length=3, max_length=255),
    _: Principal = Depends(require(Role.VIEWER)),
) -> dict[str, Any]:
    """Passive DNS audit preview (not stored)."""
    audit = audit_domain(domain.lower().strip(), DnspythonResolver())
    return {
        "domain": audit.domain,
        "score": audit.score,
        "issues": audit.issues,
        "records": audit.records,
        "stored": False,
    }
