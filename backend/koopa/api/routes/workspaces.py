"""Workspaces: the current one (info, summary, limits, members) and platform-wide admin."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm.attributes import flag_modified

from koopa import usage
from koopa.api.deps import SignedIn, get_principal, require, require_platform_admin
from koopa.core.models import ApiKey, CollectorSchedule, Finding, Membership, Tenant, User
from koopa.core.models.enums import FindingStatus, Role
from koopa.db import system_session, tenant_session
from koopa.security import Principal
from koopa.workspaces import (
    WorkspaceError,
    add_member,
    admin_count,
    create_tenant,
    create_user,
    delete_tenant,
    issue_api_key,
    normalize_email,
    revoke_api_key,
)

router = APIRouter(tags=["workspaces"])

OPEN = (FindingStatus.NEW.value, FindingStatus.TRIAGED.value, FindingStatus.IN_PROGRESS.value)


class WorkspacePatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    limits: dict[str, int | None] | None = None


class MemberIn(BaseModel):
    email: str = Field(max_length=320)
    name: str = Field(default="", max_length=200)
    role: Role = Role.ANALYST


class MemberPatch(BaseModel):
    role: Role


class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    role: Role = Role.ANALYST


class WorkspaceIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    slug: str = Field(min_length=2, max_length=63)


def _bad(exc: Exception) -> HTTPException:
    return HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))


# ---------------------------------------------------------------- current workspace


@router.get("/v1/workspace")
async def current_workspace(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
    async with system_session() as s:
        t = await s.get(Tenant, principal.tenant_id)
    assert t is not None
    return {
        "id": str(t.id),
        "slug": t.slug,
        "name": t.name,
        "role": principal.role.value,
        "auth": "user" if principal.user_id else "api_key",
        "limits": usage.clean_limits((t.settings or {}).get("limits")),
        "limit_kinds": usage.KINDS,
        "usage_today": await usage.used_today(t.id),
    }


@router.patch("/v1/workspace")
async def update_workspace(
    body: WorkspacePatch, principal: Principal = Depends(require(Role.ADMIN))
) -> dict[str, Any]:
    try:
        limits = usage.clean_limits(body.limits) if body.limits is not None else None
    except (TypeError, ValueError) as exc:
        raise _bad(exc) from exc
    async with system_session() as s:
        t = await s.get(Tenant, principal.tenant_id)
        assert t is not None
        if body.name is not None:
            t.name = body.name.strip()
        if limits is not None:
            t.settings = {**(t.settings or {}), "limits": limits}
            flag_modified(t, "settings")
    return await current_workspace(principal)


@router.get("/v1/workspace/summary")
async def workspace_summary(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
    """Headline numbers for the all-workspaces overview."""
    async with tenant_session(principal.tenant_id) as s:
        sev = dict(
            (
                await s.execute(
                    select(Finding.severity, func.count())
                    .where(Finding.status.in_(OPEN))
                    .group_by(Finding.severity)
                )
            ).all()
        )
        last_seen = (await s.execute(select(func.max(Finding.last_seen)))).scalar_one()
        errors = (
            await s.execute(
                select(func.count())
                .select_from(CollectorSchedule)
                .where(CollectorSchedule.enabled, CollectorSchedule.last_status == "error")
            )
        ).scalar_one()
        last_run = (await s.execute(select(func.max(CollectorSchedule.last_run_at)))).scalar_one()
    return {
        "open": sum(sev.values()),
        "by_severity": {k: int(v) for k, v in sev.items()},
        "collector_errors": int(errors),
        "last_finding_at": last_seen.isoformat() if last_seen else None,
        "last_run_at": last_run.isoformat() if last_run else None,
    }


# ---------------------------------------------------------------- members


@router.get("/v1/workspace/members")
async def list_members(principal: Principal = Depends(require(Role.ADMIN))) -> list[dict]:
    async with system_session() as s:
        rows = (
            await s.execute(
                select(User, Membership.role)
                .join(Membership, Membership.user_id == User.id)
                .where(Membership.tenant_id == principal.tenant_id)
                .order_by(User.email)
            )
        ).all()
    return [
        {
            "user_id": str(u.id),
            "email": u.email,
            "name": u.name,
            "role": role,
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            "pending": u.must_change_password,
        }
        for u, role in rows
    ]


@router.post("/v1/workspace/members", status_code=status.HTTP_201_CREATED)
async def add_workspace_member(
    body: MemberIn, principal: Principal = Depends(require(Role.ADMIN))
) -> dict[str, Any]:
    """Add a user by email. A new user gets a temporary password, returned once."""
    try:
        email = normalize_email(body.email)
    except WorkspaceError as exc:
        raise _bad(exc) from exc
    async with system_session() as s:
        user = (await s.execute(select(User).where(User.email == email))).scalar_one_or_none()
    temp = None
    if user is None:
        user, temp = await create_user(email, name=body.name)
    await add_member(user.id, principal.tenant_id, body.role)
    return {"user_id": str(user.id), "email": email, "role": body.role.value, "temp_password": temp}


async def _guard_self_and_last_admin(principal: Principal, user_id: uuid.UUID) -> str:
    if principal.user_id == user_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "you cannot change your own access")
    async with system_session() as s:
        role = (
            await s.execute(
                select(Membership.role).where(
                    Membership.user_id == user_id, Membership.tenant_id == principal.tenant_id
                )
            )
        ).scalar_one_or_none()
    if role is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not a member")
    return role


@router.patch("/v1/workspace/members/{user_id}")
async def change_member_role(
    user_id: uuid.UUID, body: MemberPatch, principal: Principal = Depends(require(Role.ADMIN))
) -> dict[str, Any]:
    old = await _guard_self_and_last_admin(principal, user_id)
    demote = old == Role.ADMIN.value and body.role != Role.ADMIN
    if demote and await admin_count(principal.tenant_id) <= 1:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "keep at least one admin")
    await add_member(user_id, principal.tenant_id, body.role)
    return {"user_id": str(user_id), "role": body.role.value}


@router.delete("/v1/workspace/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(
    user_id: uuid.UUID, principal: Principal = Depends(require(Role.ADMIN))
) -> None:
    old = await _guard_self_and_last_admin(principal, user_id)
    if old == Role.ADMIN.value and await admin_count(principal.tenant_id) <= 1:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "keep at least one admin")
    async with system_session() as s:
        m = (
            await s.execute(
                select(Membership).where(
                    Membership.user_id == user_id, Membership.tenant_id == principal.tenant_id
                )
            )
        ).scalar_one()
        await s.delete(m)


# ---------------------------------------------------------------- API keys


def _key_out(k: ApiKey) -> dict[str, Any]:
    return {
        "id": str(k.id),
        "name": k.name,
        "prefix": k.prefix,
        "role": k.role,
        "created_at": k.created_at.isoformat() if k.created_at else None,
        "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
        "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None,
    }


@router.get("/v1/workspace/api-keys")
async def list_api_keys(principal: Principal = Depends(require(Role.ADMIN))) -> list[dict]:
    async with system_session() as s:
        rows = (
            (
                await s.execute(
                    select(ApiKey)
                    .where(ApiKey.tenant_id == principal.tenant_id)
                    .order_by(ApiKey.revoked_at.is_not(None), ApiKey.created_at.desc())
                )
            )
            .scalars()
            .all()
        )
    return [{**_key_out(k), "current": k.id == principal.key_id} for k in rows]


@router.post("/v1/workspace/api-keys", status_code=status.HTTP_201_CREATED)
async def create_workspace_api_key(
    body: KeyIn, principal: Principal = Depends(require(Role.ADMIN))
) -> dict[str, Any]:
    """Create a key for this workspace; ``key`` is shown in this response only."""
    row, key = await issue_api_key(principal.tenant_id, body.name, body.role)
    return {**_key_out(row), "key": key}


@router.delete("/v1/workspace/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_workspace_api_key(
    key_id: uuid.UUID, principal: Principal = Depends(require(Role.ADMIN))
) -> None:
    if key_id == principal.key_id:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "this is the key you are using; revoke it from another"
        )
    if not await revoke_api_key(principal.tenant_id, key_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "key not found or already revoked")


# ---------------------------------------------------------------- platform admin


@router.get("/v1/platform/workspaces")
async def all_workspaces(_: SignedIn = Depends(require_platform_admin)) -> list[dict]:
    async with system_session() as s:
        rows = (
            await s.execute(
                select(Tenant, func.count(Membership.id))
                .outerjoin(Membership, Membership.tenant_id == Tenant.id)
                .group_by(Tenant.id)
                .order_by(Tenant.name)
            )
        ).all()
    return [
        {
            "id": str(t.id),
            "slug": t.slug,
            "name": t.name,
            "members": int(n),
            "created_at": t.created_at.isoformat() if t.created_at else None,
        }
        for t, n in rows
    ]


@router.post("/v1/platform/workspaces", status_code=status.HTTP_201_CREATED)
async def new_workspace(
    body: WorkspaceIn, me: SignedIn = Depends(require_platform_admin)
) -> dict[str, Any]:
    try:
        t = await create_tenant(body.name, body.slug.strip().lower())
    except WorkspaceError as exc:
        raise _bad(exc) from exc
    await add_member(me.user_id, t.id, Role.ADMIN)
    return {"id": str(t.id), "slug": t.slug, "name": t.name, "role": Role.ADMIN.value}


@router.delete("/v1/platform/workspaces/{slug}", status_code=status.HTTP_204_NO_CONTENT)
async def drop_workspace(
    slug: str,
    confirm: str = Query(description="type the slug again"),
    _: SignedIn = Depends(require_platform_admin),
) -> None:
    if confirm != slug:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "confirm must equal the slug")
    async with system_session() as s:
        t = (await s.execute(select(Tenant).where(Tenant.slug == slug))).scalar_one_or_none()
    if t is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace not found")
    await delete_tenant(t.id)
