"""Minimal read-only TAXII 2.1 server (per-tenant collections)."""

from __future__ import annotations

import base64
import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from koopa.config import get_settings
from koopa.core.models import Tenant
from koopa.core.models.enums import Role
from koopa.db import admin_session, tenant_session
from koopa.security import Principal
from koopa.sharing.auth import require_flexible
from koopa.sharing.query import load_findings
from koopa.sharing.settings import get_sharing_settings, tenant_sharing
from koopa.sharing.stix import build_bundle, stix_id, tenant_identity

TAXII_CT = "application/taxii+json;version=2.1"
STIX_CT = "application/stix+json;version=2.1"

router = APIRouter(tags=["taxii"])


def _taxii_response(payload: dict[str, Any], status_code: int = 200) -> Response:
    return Response(
        content=json.dumps(payload),
        status_code=status_code,
        media_type=TAXII_CT,
        headers={"Content-Type": TAXII_CT},
    )


def _base(request: Request) -> str:
    settings = get_settings()
    return (settings.public_url or str(request.base_url)).rstrip("/")


async def _tenant(principal: Principal) -> Tenant:
    async with admin_session() as s:
        t = await s.get(Tenant, principal.tenant_id)
    if t is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "tenant not found")
    return t


def _collections(base: str) -> list[dict[str, Any]]:
    return [
        {
            "id": "koopa-indicators",
            "title": "KOOPA high-confidence indicators",
            "description": "severity≥high, confidence≥0.7, not resolved; TLP:RED excluded",
            "can_read": True,
            "can_write": False,
            "media_types": [STIX_CT],
        },
        {
            "id": "koopa-all",
            "title": "KOOPA all exportable findings",
            "description": "All findings allowed by TLP filter (never TLP:RED)",
            "can_read": True,
            "can_write": False,
            "media_types": [STIX_CT],
        },
    ]


@router.get("/taxii2/")
async def discovery(
    request: Request,
    _: Principal = Depends(require_flexible(Role.VIEWER)),
) -> Response:
    base = _base(request)
    return _taxii_response(
        {
            "title": "KOOPA TAXII 2.1",
            "description": "Read-only TAXII server for KOOPA CTI exports",
            "default": f"{base}/taxii2/koopa/",
            "api_roots": [f"{base}/taxii2/koopa/"],
        }
    )


@router.get("/taxii2/koopa/")
async def api_root(
    request: Request,
    _: Principal = Depends(require_flexible(Role.VIEWER)),
) -> Response:
    base = _base(request)
    return _taxii_response(
        {
            "title": "KOOPA",
            "description": "Per-tenant STIX collections (RLS via API key)",
            "versions": ["application/taxii+json;version=2.1"],
            "max_content_length": 10_485_760,
            "collections": f"{base}/taxii2/koopa/collections/",
        }
    )


@router.get("/taxii2/koopa/collections/")
async def list_collections(
    request: Request,
    _: Principal = Depends(require_flexible(Role.VIEWER)),
) -> Response:
    return _taxii_response({"collections": _collections(_base(request))})


@router.get("/taxii2/koopa/collections/{collection_id}/")
async def get_collection(
    collection_id: str,
    request: Request,
    _: Principal = Depends(require_flexible(Role.VIEWER)),
) -> Response:
    for c in _collections(_base(request)):
        if c["id"] == collection_id:
            return _taxii_response(c)
    raise HTTPException(status.HTTP_404_NOT_FOUND, "collection not found")


def _parse_added_after(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def object_sort_key(obj: dict[str, Any]) -> tuple[str, str]:
    """Stable ordering for TAXII paging: (modified|created, id)."""
    stamp = str(obj.get("modified") or obj.get("created") or "")
    return (stamp, str(obj.get("id") or ""))


def encode_cursor(key: tuple[str, str]) -> str:
    raw = f"{key[0]}\n{key[1]}".encode()
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(token: str) -> tuple[str, str] | None:
    if not token:
        return None
    pad = "=" * (-len(token) % 4)
    try:
        raw = base64.urlsafe_b64decode(token + pad).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if "\n" not in raw:
        return None
    stamp, oid = raw.split("\n", 1)
    return (stamp, oid)


async def _collection_objects(
    principal: Principal,
    collection_id: str,
    *,
    added_after: str | None,
    match_type: list[str] | None,
    match_id: list[str] | None,
    limit: int,
    next_token: str | None,
) -> tuple[list[dict[str, Any]], bool, str | None]:
    if collection_id not in ("koopa-indicators", "koopa-all"):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "collection not found")
    tenant = await _tenant(principal)
    sharing = tenant_sharing(tenant.settings)
    page = max(1, min(limit, get_sharing_settings().taxii_page_size))
    kind = "indicators" if collection_id == "koopa-indicators" else "all"
    since = _parse_added_after(added_after)

    async with tenant_session(principal.tenant_id) as session:
        # Load all matching findings; page in STIX-object space (not finding offset).
        window = await load_findings(
            session,
            tenant_default_tlp=sharing["default_tlp"],
            collection=kind,
            since=since,
        )
    settings = get_settings()
    bundle = build_bundle(
        window,
        tenant_id=principal.tenant_id,
        tenant_name=tenant.name,
        public_url=settings.public_url,
        default_tlp=sharing["default_tlp"],
    )
    objects = list(bundle.get("objects") or [])
    if not any(o.get("type") == "identity" for o in objects):
        objects.insert(0, tenant_identity(principal.tenant_id, tenant.name))

    if match_id:
        wanted = set(match_id)
        objects = [o for o in objects if o.get("id") in wanted]
    if match_type:
        wanted_t = set(match_type)
        objects = [o for o in objects if o.get("type") in wanted_t]

    objects.sort(key=object_sort_key)

    cursor = decode_cursor(next_token) if next_token else None
    if cursor is not None:
        objects = [o for o in objects if object_sort_key(o) > cursor]

    more = len(objects) > page
    page_objs = objects[:page]
    next_val = encode_cursor(object_sort_key(page_objs[-1])) if more and page_objs else None
    return page_objs, more, next_val


@router.get("/taxii2/koopa/collections/{collection_id}/objects/")
async def get_objects(
    collection_id: str,
    request: Request,
    added_after: str | None = None,
    limit: int = Query(100, ge=1, le=1000),
    next: str | None = Query(None, alias="next"),
    principal: Principal = Depends(require_flexible(Role.VIEWER)),
) -> Response:
    match_type = request.query_params.getlist("match[type]") or None
    match_id = request.query_params.getlist("match[id]") or None
    objects, more, next_token = await _collection_objects(
        principal,
        collection_id,
        added_after=added_after,
        match_type=match_type,
        match_id=match_id,
        limit=limit,
        next_token=next,
    )
    body: dict[str, Any] = {"more": more, "objects": objects}
    if next_token:
        body["next"] = next_token
    return _taxii_response(body)


@router.get("/taxii2/koopa/collections/{collection_id}/manifest/")
async def get_manifest(
    collection_id: str,
    request: Request,
    added_after: str | None = None,
    limit: int = Query(100, ge=1, le=1000),
    next: str | None = Query(None, alias="next"),
    principal: Principal = Depends(require_flexible(Role.VIEWER)),
) -> Response:
    match_type = request.query_params.getlist("match[type]") or None
    objects, more, next_token = await _collection_objects(
        principal,
        collection_id,
        added_after=added_after,
        match_type=match_type,
        match_id=None,
        limit=limit,
        next_token=next,
    )
    objects = [o for o in objects if o.get("type") != "marking-definition"]
    objects = [
        o for o in objects if o.get("id") != stix_id("identity", principal.tenant_id, "tenant")
    ]
    records = []
    for o in objects:
        if "created" not in o:
            continue
        records.append(
            {
                "id": o["id"],
                "date_added": o.get("modified") or o.get("created"),
                "version": o.get("modified") or o.get("created"),
                "media_type": STIX_CT,
            }
        )
    body: dict[str, Any] = {"more": more, "objects": records}
    if next_token:
        body["next"] = next_token
    return _taxii_response(body)
