import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.api.schemas import AssetIn, AssetOut, Page
from koopa.core.models import Asset
from koopa.core.models.enums import AssetType, Role
from koopa.security import Principal

router = APIRouter(prefix="/v1/assets", tags=["assets"])


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
async def create_asset(
    body: AssetIn,
    principal: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> Asset:
    stmt = insert(Asset).values(tenant_id=principal.tenant_id, **body.model_dump(mode="json"))
    stmt = stmt.on_conflict_do_update(
        index_elements=[Asset.tenant_id, Asset.type, Asset.value],
        set_={"attributes": stmt.excluded.attributes, "criticality": stmt.excluded.criticality},
    ).returning(Asset)
    return (await session.execute(stmt)).scalar_one()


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
