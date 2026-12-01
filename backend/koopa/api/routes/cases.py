import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.api.schemas import CaseIn, CaseOut, CaseUpdate, FindingOut, Page
from koopa.core.models import Case, Finding
from koopa.core.models.enums import CaseStatus, Role
from koopa.security import Principal

router = APIRouter(prefix="/v1/cases", tags=["cases"])


@router.post("", response_model=CaseOut, status_code=status.HTTP_201_CREATED)
async def create_case(
    body: CaseIn,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> Case:
    case = Case(
        tenant_id=principal.tenant_id,
        title=body.title,
        description=body.description,
        severity=body.severity.value,
        assignee=body.assignee,
    )
    session.add(case)
    await session.flush()
    if body.finding_ids:
        await session.execute(
            update(Finding).where(Finding.id.in_(body.finding_ids)).values(case_id=case.id)
        )
    await session.refresh(case)
    return case


@router.get("", response_model=Page[CaseOut])
async def list_cases(
    status_: CaseStatus | None = Query(None, alias="status"),
    limit: int = Query(50, le=500),
    offset: int = 0,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    q = select(Case)
    if status_:
        q = q.where(Case.status == status_.value)
    total = await session.scalar(select(func.count()).select_from(q.subquery()))
    rows = await session.execute(q.order_by(Case.created_at.desc()).limit(limit).offset(offset))
    return {"items": rows.scalars().all(), "total": total, "limit": limit, "offset": offset}


@router.get("/{case_id}/findings", response_model=list[FindingOut])
async def case_findings(
    case_id: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> list[Finding]:
    if await session.get(Case, case_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "case not found")
    rows = await session.execute(
        select(Finding).where(Finding.case_id == case_id).order_by(Finding.risk_score.desc())
    )
    return list(rows.scalars())


@router.patch("/{case_id}", response_model=CaseOut)
async def update_case(
    case_id: uuid.UUID,
    body: CaseUpdate,
    _: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> Case:
    case = await session.get(Case, case_id)
    if case is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "case not found")
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(case, k, v.value if hasattr(v, "value") else v)
    await session.flush()
    await session.refresh(case)
    return case
