"""Test fixtures. Integration tests need PostgreSQL and Redis (see docs/DEVELOPMENT.md).

The test database is rebuilt from migrations once per session. The API runs as the
non-owner role, so row-level security is exercised exactly as in production.
"""

import os
import socket
import uuid
from urllib.parse import urlparse

# KOOPA_TEST_DB / KOOPA_TEST_REDIS_DB let parallel checkouts use separate databases.
_DB = os.environ.get("KOOPA_TEST_DB", "koopa_test")
_REDIS_DB = os.environ.get("KOOPA_TEST_REDIS_DB", "15")
os.environ.setdefault(
    "KOOPA_DATABASE_URL", f"postgresql+asyncpg://koopa_app:koopa_app@localhost:5432/{_DB}"
)
os.environ.setdefault(
    "KOOPA_DATABASE_ADMIN_URL", f"postgresql+asyncpg://koopa:koopa@localhost:5432/{_DB}"
)
os.environ.setdefault("KOOPA_REDIS_URL", f"redis://localhost:6379/{_REDIS_DB}")

import pytest  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402

from koopa.cli import create_api_key, create_tenant, migrate  # noqa: E402
from koopa.config import get_settings  # noqa: E402
from koopa.core.models.enums import Role  # noqa: E402


def _host_from_url(url: str) -> str | None:
    try:
        return urlparse(url).hostname
    except Exception:
        return None


_ALLOWED_HOSTS = {
    "127.0.0.1",
    "::1",
    "localhost",
    _host_from_url(os.environ["KOOPA_DATABASE_URL"]),
    _host_from_url(os.environ["KOOPA_DATABASE_ADMIN_URL"]),
    _host_from_url(os.environ["KOOPA_REDIS_URL"]),
}
_ALLOWED_HOSTS.discard(None)


@pytest.fixture(scope="session", autouse=True)
def block_external_network():
    """Refuse outbound TCP to non-local hosts so tests cannot hit the public internet."""
    real_connect = socket.socket.connect

    def guarded_connect(self, address):  # type: ignore[no-untyped-def]
        host = address[0] if isinstance(address, tuple) else str(address)
        if isinstance(host, bytes):
            host = host.decode()
        # Strip zone id from IPv6 (fe80::1%eth0)
        host = host.split("%", 1)[0]
        if host not in _ALLOWED_HOSTS and not host.startswith("127."):
            raise RuntimeError(f"external network blocked in tests: {host!r}")
        return real_connect(self, address)

    socket.socket.connect = guarded_connect  # type: ignore[method-assign]
    yield
    socket.socket.connect = real_connect  # type: ignore[method-assign]


@pytest.fixture(scope="session", autouse=True)
async def database():
    settings = get_settings()
    engine = create_async_engine(settings.database_admin_url)
    # Two pytest runs on one test DB wipe each other's schema mid-run; the second waits here.
    lock = await engine.connect()
    await lock.execute(text("SELECT pg_advisory_lock(4242)"))
    await lock.commit()
    async with engine.begin() as conn:
        await conn.execute(text("DROP SCHEMA public CASCADE"))
        await conn.execute(text("CREATE SCHEMA public"))
    # alembic's env.py calls asyncio.run(); run it outside the test loop
    import asyncio

    await asyncio.to_thread(migrate, settings.database_admin_url)
    from koopa.bus import get_redis

    await get_redis().flushdb()
    yield
    await lock.close()  # ends the session, which releases the lock
    await engine.dispose()


@pytest.fixture
async def app():
    from koopa.main import create_app

    return create_app()


async def _tenant_client(app, role: Role = Role.ADMIN):
    slug = f"t-{uuid.uuid4().hex[:10]}"
    tenant = await create_tenant(slug.upper(), slug)
    key = await create_api_key(slug, "test", role)
    client = AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test", headers={"X-API-Key": key}
    )
    client.tenant_id = tenant.id  # type: ignore[attr-defined]
    client.slug = slug  # type: ignore[attr-defined]
    return client


@pytest.fixture
async def client(app):
    c = await _tenant_client(app)
    yield c
    await c.aclose()


@pytest.fixture
async def other_client(app):
    c = await _tenant_client(app)
    yield c
    await c.aclose()


@pytest.fixture
def make_client(app):
    clients = []

    async def factory(role: Role = Role.ADMIN, slug: str | None = None):
        if slug:
            key = await create_api_key(slug, "extra", role)
            c = AsyncClient(
                transport=ASGITransport(app=app), base_url="http://test", headers={"X-API-Key": key}
            )
        else:
            c = await _tenant_client(app, role)
        clients.append(c)
        return c

    yield factory
