"""Identity API: import, masked list, reveal audit, HIBP/GitHub status."""

import io
import zipfile

from sqlalchemy import select

from koopa.core.models.enums import Role
from koopa.db import tenant_session
from koopa.modules.identity.models import IdentityAuditEvent, IdentityExposure


async def _asset(client, **kwargs):
    r = await client.post("/v1/assets", json=kwargs)
    assert r.status_code == 201, r.text
    return r.json()


async def test_import_list_reveal_audit(client):
    await _asset(client, type="domain", value="demobank.com.pk", criticality=5)
    await _asset(
        client,
        type="email_domain",
        value="demobank.com.pk",
        criticality=4,
    )
    combo = (
        b"https://portal.demobank.com.pk/login:alice.khan@demobank.com.pk:PlainSecret99\n"
        b"https://vpn.demobank.com.pk/:bkhan:ReuseSame!99\n"
    )
    r = await client.post(
        "/v1/identity/import?filename=combo.txt&require_match=true&process=true",
        content=combo,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["exposures_created"] >= 1
    assert body["matched"] >= 1

    page = (await client.get("/v1/identity/exposures")).json()
    assert page["total"] >= 1
    item = page["items"][0]
    blob = str(page)
    assert "PlainSecret99" not in blob
    assert "alice.khan@" not in blob
    assert item["email"] or item["username"]
    assert "*" in (item["email"] or item["username"] or item.get("password") or "*")

    eid = item["id"]
    revealed = (await client.post(f"/v1/identity/exposures/{eid}/reveal")).json()
    assert revealed.get("email") or revealed.get("username")
    if revealed.get("email"):
        assert "@" in revealed["email"]

    async with tenant_session(client.tenant_id) as session:
        audits = (await session.execute(select(IdentityAuditEvent))).scalars().all()
        assert audits
        assert all(a.action.startswith("reveal_") for a in audits)
        rows = (await session.execute(select(IdentityExposure))).scalars().all()
        for row in rows:
            assert "PlainSecret99" not in (row.password_masked or "")
            if row.password_hash:
                assert "PlainSecret99" not in row.password_hash


async def test_viewer_cannot_reveal(client, make_client):
    await _asset(client, type="domain", value="demobank.com.pk", criticality=5)
    r = await client.post(
        "/v1/identity/import?filename=c.txt&require_match=false",
        content=b"https://a.demobank.com.pk/:u@demobank.com.pk:x\n",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 201
    eid = (await client.get("/v1/identity/exposures")).json()["items"][0]["id"]

    viewer = await make_client(Role.VIEWER, slug=client.slug)
    r = await viewer.post(f"/v1/identity/exposures/{eid}/reveal")
    assert r.status_code == 403


async def test_status_hibp_not_configured(client):
    status = (await client.get("/v1/identity/status")).json()
    assert status["sources"]["hudsonrock"] is True
    assert status["sources"]["stealer_import"] is True
    assert status["sources"]["hibp"] is False


async def test_zip_import(client):
    await _asset(client, type="domain", value="demobank.com.pk", criticality=5)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "Passwords.txt",
            "URL: https://x.demobank.com.pk/\nUsername: z@demobank.com.pk\nPassword: zz\n",
        )
    r = await client.post(
        "/v1/identity/import?filename=loot.zip&require_match=false",
        content=buf.getvalue(),
        headers={"Content-Type": "application/zip"},
    )
    assert r.status_code == 201, r.text
    assert r.json()["exposures_created"] >= 1


async def test_rls_isolates_exposures(client, other_client):
    await _asset(client, type="domain", value="demobank.com.pk", criticality=5)
    await client.post(
        "/v1/identity/import?filename=a.txt&require_match=false",
        content=b"https://a.demobank.com.pk/:a@demobank.com.pk:p\n",
        headers={"Content-Type": "application/octet-stream"},
    )
    r = await other_client.get("/v1/identity/exposures")
    assert r.status_code == 200
    assert r.json()["total"] == 0
