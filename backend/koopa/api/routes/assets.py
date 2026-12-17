import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.api.schemas import AssetIn, AssetOut, Page
from koopa.core.models import Asset
from koopa.core.models.enums import AssetType, Role
from koopa.modules.surface.authz import strip_scan_authorization
from koopa.security import Principal

router = APIRouter(prefix="/v1/assets", tags=["assets"])

_SCAN_KEYS = frozenset(
    {
        "scan_authorized",
        "scan_authorized_at",
        "scan_authorized_by",
        "scan_attestation",
    }
)


def _preserve_scan_attrs(prior: dict, incoming: dict) -> dict:
    """Merge upsert attributes: strip consent from input, keep prior consent."""
    prior = dict(prior or {})
    prior_scan = {
        k: v for k, v in prior.items() if k in _SCAN_KEYS or k.startswith("scan_authorized")
    }
    merged = strip_scan_authorization({**prior, **(incoming or {})})
    merged.update(prior_scan)
    return merged


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
async def create_asset(
    body: AssetIn,
    principal: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> Asset:
    """Create or upsert an asset. Scan consent is surface-authorize only."""
    existing = (
        await session.execute(
            select(Asset).where(
                Asset.tenant_id == principal.tenant_id,
                Asset.type == body.type.value,
                Asset.value == body.value,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        existing.attributes = _preserve_scan_attrs(dict(existing.attributes or {}), body.attributes)
        existing.criticality = body.criticality
        await session.flush()
        return existing

    asset = Asset(
        tenant_id=principal.tenant_id,
        type=body.type.value,
        value=body.value,
        attributes=strip_scan_authorization(body.attributes),
        criticality=body.criticality,
    )
    session.add(asset)
    await session.flush()
    return asset


@router.get("", response_model=Page[AssetOut])
async def list_assets(
    type: AssetType | None = None,
    limit: int = Query(100, le=1000),
    offset: int = 0,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    q = select(Asset)
    if type:
        q = q.where(Asset.type == type.value)
    total = await session.scalar(select(func.count()).select_from(q.subquery()))
    rows = await session.execute(q.order_by(Asset.created_at).limit(limit).offset(offset))
    return {"items": rows.scalars().all(), "total": total, "limit": limit, "offset": offset}


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: uuid.UUID,
    _: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> None:
    asset = await session.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset not found")
    await session.delete(asset)
