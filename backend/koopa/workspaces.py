"""Workspaces (tenants) and their users: create/delete workspaces, users, memberships.

Creating and deleting workspaces uses the owner connection (``admin_session``) because the
runtime role cannot write ``tenants``; callers must check the caller is a platform admin.
"""

from __future__ import annotations

import re
import uuid

from sqlalchemy import delete, func, select

from koopa.core.models import Membership, Tenant, User
from koopa.core.models.enums import Role
from koopa.db import admin_session, system_session
from koopa.security import MIN_PASSWORD, generate_temp_password, hash_password

SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


class WorkspaceError(ValueError):
    pass


async def create_tenant(name: str, slug: str) -> Tenant:
    if not SLUG.match(slug):
        raise WorkspaceError("slug: 2-63 chars, lower-case letters, digits and '-'")
    async with admin_session() as s:
        if (await s.execute(select(Tenant.id).where(Tenant.slug == slug))).first():
            raise WorkspaceError(f"workspace {slug!r} already exists")
        tenant = Tenant(name=name.strip() or slug, slug=slug)
        s.add(tenant)
        await s.flush()
        tenant_id = tenant.id
    # New tenants get every registered collector enabled (streaming still skipped by the loop).
    from koopa.scheduler.service import seed_tenant_schedules

    await seed_tenant_schedules(tenant_id)
    return tenant


async def delete_tenant(tenant_id: uuid.UUID) -> None:
    """Delete a workspace and, through FK cascades, every row it owns."""
    async with admin_session() as s:
        await s.execute(delete(Tenant).where(Tenant.id == tenant_id))


def normalize_email(email: str) -> str:
    email = email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise WorkspaceError("not a valid email address")
    return email


async def create_user(
    email: str,
    *,
    name: str = "",
    password: str | None = None,
    platform_admin: bool = False,
) -> tuple[User, str | None]:
    """Create a user. Without ``password`` a temporary one is generated and returned
    (shown once); the user must change it at first sign-in."""
    email = normalize_email(email)
    temp = None
    if password is None:
        temp = password = generate_temp_password()
    elif len(password) < MIN_PASSWORD:
        raise WorkspaceError(f"password must be at least {MIN_PASSWORD} characters")
    async with system_session() as s:
        if (await s.execute(select(User.id).where(User.email == email))).first():
            raise WorkspaceError(f"user {email} already exists")
        user = User(
            email=email,
            name=name.strip(),
            password_hash=hash_password(password),
            is_platform_admin=platform_admin,
            must_change_password=temp is not None,
        )
        s.add(user)
    return user, temp


async def add_member(user_id: uuid.UUID, tenant_id: uuid.UUID, role: Role) -> None:
    async with system_session() as s:
        row = (
            await s.execute(
                select(Membership).where(
                    Membership.user_id == user_id, Membership.tenant_id == tenant_id
                )
            )
        ).scalar_one_or_none()
        if row is None:
            s.add(Membership(user_id=user_id, tenant_id=tenant_id, role=role.value))
        else:
            row.role = role.value


async def admin_count(tenant_id: uuid.UUID) -> int:
    async with system_session() as s:
        return int(
            (
                await s.execute(
                    select(func.count())
                    .select_from(Membership)
                    .where(Membership.tenant_id == tenant_id, Membership.role == Role.ADMIN.value)
                )
            ).scalar_one()
        )
