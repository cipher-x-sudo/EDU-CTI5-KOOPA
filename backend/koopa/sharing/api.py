"""REST export API under ``/v1/sharing``."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from koopa.alerts.ssrf import UnsafeURL, validate_webhook_url
from koopa.api.deps import get_session, require
from koopa.config import get_settings
from koopa.core.models import Tenant
from koopa.core.models.enums import Role
from koopa.db import admin_session
from koopa.security import Principal
from koopa.sharing.iocs import extract_iocs, iocs_csv
from koopa.sharing.misp import attribute_counts, build_misp_event
from koopa.sharing.push import decrypt_misp_key, encrypt_misp_key, push_misp_event
from koopa.sharing.query import CollectionKind, load_findings
from koopa.sharing.settings import (
    EXPORTABLE_TLP,
    get_sharing_settings,
    tenant_sharing,
)
from koopa.sharing.stix import build_bundle, object_type_counts

router = APIRouter(prefix="/v1/sharing", tags=["sharing"])


class SharingConfigOut(BaseModel):
    default_tlp: str
    misp_push_enabled: bool
    misp_url: str
    misp_key_set: bool
    misp_verify_ssl: bool
    taxii_discovery_url: str
    taxii_auth: str
    collections: list[dict[str, str]]


class SharingConfigUpdate(BaseModel):
    default_tlp: str | None = None
    misp_push_enabled: bool | None = None
    misp_url: str | None = None
    misp_api_key: str | None = Field(default=None, description="plain key; stored encrypted")
    misp_verify_ssl: bool | None = None


class PushResult(BaseModel):
    action: str
    uuid: str


def _parse_since(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid since") from exc


def _modules(raw: str | None) -> list[str] | None:
    if not raw:
        return None
    return [m.strip() for m in raw.split(",") if m.strip()]


def _statuses(raw: str | None) -> list[str] | None:
    if not raw:
        return None
    return [s.strip() for s in raw.split(",") if s.strip()]


async def _tenant(principal: Principal) -> Tenant:
    async with admin_session() as s:
        t = await s.get(Tenant, principal.tenant_id)
    if t is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "tenant not found")
    return t


@router.get("/config", response_model=SharingConfigOut)
async def get_config(
    principal: Principal = Depends(require(Role.VIEWER)),
) -> SharingConfigOut:
    tenant = await _tenant(principal)
    sharing = tenant_sharing(tenant.settings)
    secrets = dict((tenant.settings or {}).get("sharing_secrets") or {})
    base = get_settings().public_url.rstrip("/")
    return SharingConfigOut(
        default_tlp=sharing["default_tlp"],
        misp_push_enabled=sharing["misp_push_enabled"] and get_sharing_settings().misp_push_enabled,
        misp_url=sharing["misp_url"],
        misp_key_set=bool(secrets.get("misp_api_key")),
        misp_verify_ssl=sharing["misp_verify_ssl"],
        taxii_discovery_url=f"{base}/taxii2/",
        taxii_auth="X-API-Key, Authorization: Bearer <key>, or Basic (user:key)",
        collections=[
            {
                "id": "koopa-indicators",
                "url": f"{base}/taxii2/koopa/collections/koopa-indicators/",
            },
            {"id": "koopa-all", "url": f"{base}/taxii2/koopa/collections/koopa-all/"},
        ],
    )


@router.put("/config", response_model=SharingConfigOut)
async def update_config(
    body: SharingConfigUpdate,
    principal: Principal = Depends(require(Role.ADMIN)),
) -> SharingConfigOut:
    async with admin_session() as s:
        tenant = await s.get(Tenant, principal.tenant_id)
        if tenant is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "tenant not found")
        settings = dict(tenant.settings or {})
        sharing = dict(settings.get("sharing") or {})
        secrets = dict(settings.get("sharing_secrets") or {})
        if body.default_tlp is not None:
            tlp = body.default_tlp.lower()
            if tlp not in {t.value for t in EXPORTABLE_TLP}:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT,
                    "default_tlp must be clear|green|amber|amber+strict (red cannot be default)",
                )
            sharing["default_tlp"] = tlp
        if body.misp_push_enabled is not None:
            sharing["misp_push_enabled"] = body.misp_push_enabled
        if body.misp_verify_ssl is not None:
            sharing["misp_verify_ssl"] = body.misp_verify_ssl
        if body.misp_url is not None:
            url = body.misp_url.strip()
            if url:
                try:
                    validate_webhook_url(url)
                except UnsafeURL as exc:
                    raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
            sharing["misp_url"] = url
        if body.misp_api_key is not None and body.misp_api_key != "":
            secrets["misp_api_key"] = encrypt_misp_key(body.misp_api_key)
        settings["sharing"] = sharing
        settings["sharing_secrets"] = secrets
        tenant.settings = settings
        flag_modified(tenant, "settings")
        await s.flush()
    return await get_config(principal)


async def _load(
    session: AsyncSession,
    principal: Principal,
    *,
    collection: CollectionKind,
    since: str | None,
    severity_min: str | None,
    modules: str | None,
    status_filter: str | None,
    limit: int,
) -> tuple[list, Tenant, dict]:
    tenant = await _tenant(principal)
    sharing = tenant_sharing(tenant.settings)
    bundles = await load_findings(
        session,
        tenant_default_tlp=sharing["default_tlp"],
        collection=collection,
        since=_parse_since(since),
        severity_min=severity_min,
        modules=_modules(modules),
        status=_statuses(status_filter),
        limit=limit,
    )
    return bundles, tenant, sharing


@router.get("/stix/bundle")
async def stix_bundle(
    since: str | None = None,
    severity_min: str | None = None,
    modules: str | None = None,
    status: str | None = None,
    collection: Literal["all", "indicators"] = "all",
    limit: int = Query(500, ge=1, le=2000),
    principal: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    bundles, tenant, sharing = await _load(
        session,
        principal,
        collection=collection,
        since=since,
        severity_min=severity_min,
        modules=modules,
        status_filter=status,
        limit=limit,
    )
    bundle = build_bundle(
        bundles,
        tenant_id=principal.tenant_id,
        tenant_name=tenant.name,
        public_url=get_settings().public_url,
        default_tlp=sharing["default_tlp"],
    )
    return {
        **bundle,
        "x_koopa_meta": {
            "object_counts": object_type_counts(bundle),
            "findings": len(bundles),
            "default_tlp": sharing["default_tlp"],
        },
    }


@router.get("/misp/event")
async def misp_event(
    since: str | None = None,
    severity_min: str | None = None,
    modules: str | None = None,
    status: str | None = None,
    collection: Literal["all", "indicators"] = "all",
    limit: int = Query(500, ge=1, le=2000),
    principal: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    bundles, tenant, sharing = await _load(
        session,
        principal,
        collection=collection,
        since=since,
        severity_min=severity_min,
        modules=modules,
        status_filter=status,
        limit=limit,
    )
    event = build_misp_event(
        bundles,
        tenant_id=principal.tenant_id,
        tenant_name=tenant.name,
        default_tlp=sharing["default_tlp"],
    )
    return {**event, "x_koopa_meta": {"attribute_counts": attribute_counts(event)}}


@router.get("/iocs.csv")
async def iocs_csv_endpoint(
    since: str | None = None,
    severity_min: str | None = None,
    modules: str | None = None,
    status: str | None = None,
    collection: Literal["all", "indicators"] = "indicators",
    limit: int = Query(2000, ge=1, le=5000),
    principal: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> Response:
    bundles, _, _ = await _load(
        session,
        principal,
        collection=collection,
        since=since,
        severity_min=severity_min,
        modules=modules,
        status_filter=status,
        limit=limit,
    )
    return Response(
        content=iocs_csv(bundles),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="koopa-iocs.csv"'},
    )


@router.get("/iocs")
async def iocs_json(
    since: str | None = None,
    severity_min: str | None = None,
    modules: str | None = None,
    status: str | None = None,
    collection: Literal["all", "indicators"] = "indicators",
    limit: int = Query(2000, ge=1, le=5000),
    principal: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    bundles, _, _ = await _load(
        session,
        principal,
        collection=collection,
        since=since,
        severity_min=severity_min,
        modules=modules,
        status_filter=status,
        limit=limit,
    )
    return {"items": extract_iocs(bundles), "total": len(extract_iocs(bundles))}


@router.post("/misp/push", response_model=PushResult)
async def misp_push(
    since: str | None = None,
    collection: Literal["all", "indicators"] = "all",
    limit: int = Query(500, ge=1, le=2000),
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> PushResult:
    if not get_sharing_settings().misp_push_enabled:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "MISP push disabled (set KOOPA_SHARING_MISP_PUSH_ENABLED=true)",
        )
    bundles, tenant, sharing = await _load(
        session,
        principal,
        collection=collection,
        since=since,
        severity_min=None,
        modules=None,
        status_filter=None,
        limit=limit,
    )
    if not sharing["misp_push_enabled"]:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "MISP push not enabled for this tenant")
    if not sharing["misp_url"]:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "MISP URL not configured")
    secrets = dict((tenant.settings or {}).get("sharing_secrets") or {})
    token = secrets.get("misp_api_key")
    if not token:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "MISP API key not configured")
    try:
        result = await push_misp_event(
            misp_url=sharing["misp_url"],
            api_key=decrypt_misp_key(token),
            bundles=bundles,
            tenant_id=principal.tenant_id,
            tenant_name=tenant.name,
            default_tlp=sharing["default_tlp"],
            verify_ssl=sharing["misp_verify_ssl"],
        )
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"MISP push failed: {exc}") from exc
    return PushResult(action=result["action"], uuid=result["uuid"])
