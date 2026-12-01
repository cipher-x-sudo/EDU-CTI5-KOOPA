"""Row-level security is enforced by PostgreSQL itself, not only by the API."""

import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from koopa.cli import create_tenant
from koopa.core.models import Asset
from koopa.db import system_session, tenant_session


async def test_rls_blocks_cross_tenant_reads_and_writes():
    a = await create_tenant("A", f"a-{uuid.uuid4().hex[:8]}")
    b = await create_tenant("B", f"b-{uuid.uuid4().hex[:8]}")
    async with tenant_session(a.id) as s:
        s.add(Asset(tenant_id=a.id, type="domain", value="a.example"))

    async with tenant_session(b.id) as s:
        assert (await s.execute(select(Asset))).scalars().all() == []

    async with system_session() as s:  # no tenant set: sees nothing
        assert (await s.execute(select(Asset))).scalars().all() == []

    with pytest.raises(DBAPIError):  # WITH CHECK: cannot write rows for another tenant
        async with tenant_session(b.id) as s:
            s.add(Asset(tenant_id=a.id, type="domain", value="sneaky.example"))


async def test_app_role_cannot_change_schema_or_tenants():
    with pytest.raises(DBAPIError):
        async with system_session() as s:
            await s.execute(text("DROP TABLE findings"))
    with pytest.raises(DBAPIError):
        async with system_session() as s:
            await s.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (gen_random_uuid(), 'x', 'x')")
            )
