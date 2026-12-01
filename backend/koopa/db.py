"""Database engines and tenant-scoped sessions.

Every tenant-owned table is protected by PostgreSQL row-level security (RLS).
A session is bound to one tenant by setting the transaction-local GUC
``app.tenant_id``; the policies compare each row's ``tenant_id`` against it.
"""

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from functools import lru_cache

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from koopa.config import get_settings


@lru_cache
def get_engine() -> AsyncEngine:
    return create_async_engine(get_settings().database_url, pool_pre_ping=True)


@lru_cache
def get_admin_engine() -> AsyncEngine:
    return create_async_engine(get_settings().database_admin_url, pool_pre_ping=True)


def _sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


@asynccontextmanager
async def tenant_session(tenant_id: uuid.UUID) -> AsyncIterator[AsyncSession]:
    """A session that can only see and write rows belonging to ``tenant_id``."""
    async with _sessionmaker(get_engine())() as session, session.begin():
        await session.execute(
            text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": str(tenant_id)}
        )
        yield session


@asynccontextmanager
async def system_session() -> AsyncIterator[AsyncSession]:
    """A session without a tenant: it can read only non-tenant tables (tenants, api_keys)."""
    async with _sessionmaker(get_engine())() as session, session.begin():
        yield session


@asynccontextmanager
async def admin_session() -> AsyncIterator[AsyncSession]:
    """Owner session for administrative tasks (tenant bootstrap). Never used by the API."""
    async with _sessionmaker(get_admin_engine())() as session, session.begin():
        yield session
