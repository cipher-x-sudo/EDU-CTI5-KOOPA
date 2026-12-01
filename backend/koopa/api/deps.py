"""FastAPI dependencies: API-key authentication, RBAC and tenant-scoped sessions."""

from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.models import ApiKey
from koopa.core.models.enums import Role
from koopa.db import system_session, tenant_session
from koopa.security import Principal, hash_api_key

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def get_principal(key: str | None = Security(_api_key_header)) -> Principal:
    if not key:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing X-API-Key header")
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


def require(role: Role) -> Callable[[Principal], Principal]:
    def check(principal: Principal = Depends(get_principal)) -> Principal:
        if not principal.has(role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"requires role {role.value}")
        return principal

    return check


async def get_session(principal: Principal = Depends(get_principal)) -> AsyncIterator[AsyncSession]:
    async with tenant_session(principal.tenant_id) as session:
        yield session
