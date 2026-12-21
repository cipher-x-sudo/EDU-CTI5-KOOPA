import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.api.schemas import EntityOut, FindingDetail, FindingOut, FindingUpdate, Page
from koopa.core.models import Case, Entity, Finding, FindingEntity
from koopa.core.models.enums import FindingStatus, Module, Role, Severity
from koopa.security import Principal

router = APIRouter(prefix="/v1/findings", tags=["findings"])


@router.get("", response_model=Page[FindingOut])
async def list_findings(
    module: Module | None = None,
    severity: Severity | None = None,
    status_: FindingStatus | None = Query(None, alias="status"),
    min_risk: int = Query(0, ge=0, le=100),
    asset_id: uuid.UUID | None = None,
    category: str | None = None,
    q: str | None = Query(None, description="search in title"),
    limit: int = Query(50, le=500),
    offset: int = 0,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    query = select(Finding).where(Finding.risk_score >= min_risk)
    if module:
        query = query.where(Finding.module == module.value)
    if severity:
        query = query.where(Finding.severity == severity.value)
    if status_:
        query = query.where(Finding.status == status_.value)
    if asset_id:
        query = query.where(Finding.asset_id == asset_id)
    if category:
        query = query.where(Finding.category == category)
    if q:
        query = query.where(Finding.title.ilike(f"%{q}%"))
    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    rows = await session.execute(
        query.order_by(Finding.risk_score.desc(), Finding.last_seen.desc())
        .limit(limit)
        .offset(offset)
    )
    return {"items": rows.scalars().all(), "total": total, "limit": limit, "offset": offset}


async def _detail(session: AsyncSession, finding: Finding) -> FindingDetail:
    entities = (
        (
            await session.execute(
                select(Entity)
                .join(FindingEntity, FindingEntity.entity_id == Entity.id)
                .where(FindingEntity.finding_id == finding.id)
            )
        )
        .scalars()
        .all()
    )
    base = FindingOut.model_validate(finding).model_dump()
    return FindingDetail(
        **base, evidence=finding.evidence, entities=[EntityOut.model_validate(e) for e in entities]
    )


@router.get("/{finding_id}", response_model=FindingDetail)
async def get_finding(
    finding_id: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> FindingDetail:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    return await _detail(session, finding)


@router.patch("/{finding_id}", response_model=FindingOut)
async def update_finding(
    finding_id: uuid.UUID,
    body: FindingUpdate,
    _: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> Finding:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    data = body.model_dump(exclude_unset=True)
    if data.get("case_id") and await session.get(Case, data["case_id"]) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "case not found")
    if "tlp" in data:
        if data["tlp"] is None or str(data["tlp"]).strip() == "":
            data["tlp"] = None  # inherit tenant sharing.default_tlp
        else:
            allowed = {"clear", "green", "amber", "amber+strict", "red"}
            if str(data["tlp"]).lower() not in allowed:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid tlp")
            data["tlp"] = str(data["tlp"]).lower()
    for k, v in data.items():
        setattr(finding, k, v.value if hasattr(v, "value") else v)
    await session.flush()
    await session.refresh(finding)
    return finding
