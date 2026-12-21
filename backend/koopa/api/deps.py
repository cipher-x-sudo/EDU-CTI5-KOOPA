"""FastAPI dependencies: authentication, RBAC and tenant-scoped sessions.

Two ways in:
- ``X-API-Key: kpa_...``: the key belongs to exactly one workspace (tenant).
- ``Authorization: Bearer kss_...`` (dashboard sign-in) plus ``X-Workspace: <slug or id>``:
  the user's membership in that workspace gives the role. Platform admins may open any
  workspace as admin.
"""

import contextlib
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.models import ApiKey, Membership, Tenant, User, UserSession
from koopa.core.models.enums import Role
from koopa.db import system_session, tenant_session
from koopa.security import SESSION_PREFIX, Principal, hash_api_key

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class SignedIn:
    user_id: uuid.UUID
    session_id: uuid.UUID
    is_platform_admin: bool


async def _session_user(token: str) -> SignedIn:
    now = datetime.now(UTC)
    async with system_session() as s:
        row = (
            await s.execute(
                select(UserSession.id, User.id, User.is_platform_admin)
                .join(User, User.id == UserSession.user_id)
                .where(
                    UserSession.token_hash == hash_api_key(token),
                    UserSession.revoked_at.is_(None),
                    UserSession.expires_at > now,
                    User.disabled_at.is_(None),
                )
            )
        ).one_or_none()
        if row is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired or invalid")
        await s.execute(
            update(UserSession).where(UserSession.id == row[0]).values(last_used_at=now)
        )
        return SignedIn(user_id=row[1], session_id=row[0], is_platform_admin=row[2])


async def get_signed_in(
    creds: HTTPAuthorizationCredentials | None = Security(_bearer),
) -> SignedIn:
    """The signed-in dashboard user (no workspace needed)."""
    if creds is None or not creds.credentials.startswith(SESSION_PREFIX):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "sign in required")
    return await _session_user(creds.credentials)


async def resolve_workspace(s: AsyncSession, ref: str) -> Tenant | None:
    cond = [Tenant.slug == ref]
    with contextlib.suppress(ValueError):
        cond.append(Tenant.id == uuid.UUID(ref))
    return (await s.execute(select(Tenant).where(or_(*cond)))).scalar_one_or_none()


async def get_principal(
    key: str | None = Security(_api_key_header),
    creds: HTTPAuthorizationCredentials | None = Security(_bearer),
    workspace: str | None = Header(default=None, alias="X-Workspace"),
) -> Principal:
    if key:
        async with system_session() as session:
            row = (
                await session.execute(
                    select(ApiKey).where(
                        ApiKey.key_hash == hash_api_key(key), ApiKey.revoked_at.is_(None)
                    )
                )
            ).scalar_one_or_none()
            if row is None:
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid API key")
            await session.execute(
                update(ApiKey).where(ApiKey.id == row.id).values(last_used_at=datetime.now(UTC))
            )
            return Principal(row.tenant_id, row.id, Role(row.role))
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing X-API-Key header")
    user = await get_signed_in(creds)
    if not workspace:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "missing X-Workspace header")
    async with system_session() as s:
        tenant = await resolve_workspace(s, workspace)
        if tenant is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "no access to this workspace")
        role = (
            await s.execute(
                select(Membership.role).where(
                    Membership.user_id == user.user_id, Membership.tenant_id == tenant.id
                )
            )
        ).scalar_one_or_none()
    if role is None and user.is_platform_admin:
        role = Role.ADMIN.value
    if role is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "no access to this workspace")
    return Principal(tenant.id, None, Role(role), user_id=user.user_id)


def require(role: Role) -> Callable[[Principal], Principal]:
    def check(principal: Principal = Depends(get_principal)) -> Principal:
        if not principal.has(role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"requires role {role.value}")
        return principal

    return check


async def require_platform_admin(user: SignedIn = Depends(get_signed_in)) -> SignedIn:
    if not user.is_platform_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "requires platform admin")
    return user


async def get_session(principal: Principal = Depends(get_principal)) -> AsyncIterator[AsyncSession]:
    async with tenant_session(principal.tenant_id) as session:
        yield session
