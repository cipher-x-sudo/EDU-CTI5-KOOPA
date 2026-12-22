"""Users + workspaces: sign-in, switching by X-Workspace, isolation, members, platform admin,
daily limits."""

import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from koopa import usage
from koopa.core.models.enums import Role
from koopa.security import hash_password, verify_password
from koopa.workspaces import add_member, create_user

PW = "correct-horse-battery"


@pytest.fixture
async def anon(app):
    c = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    yield c
    await c.aclose()


def _email() -> str:
    return f"u{uuid.uuid4().hex[:8]}@example.com"


async def _login(anon, email, password=PW):
    r = await anon.post("/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def _h(token, ws=None):
    h = {"Authorization": f"Bearer {token}"}
    if ws:
        h["X-Workspace"] = ws
    return h


def test_password_hash_roundtrip():
    h = hash_password(PW)
    assert h.startswith("scrypt$") and verify_password(PW, h)
    assert not verify_password("wrong-password", h) and not verify_password(PW, "garbage")


async def test_user_sees_only_their_workspaces(client, other_client, anon):
    email = _email()
    user, _ = await create_user(email, password=PW)
    await add_member(user.id, client.tenant_id, Role.ANALYST)
    await add_member(user.id, other_client.tenant_id, Role.VIEWER)
    third = (await anon.get("/v1/workspace")).status_code
    assert third == 401

    await client.post("/v1/assets", json={"type": "brand", "value": "Alpha Bank"})
    await other_client.post("/v1/assets", json={"type": "brand", "value": "Beta Pay"})

    out = await _login(anon, email)
    slugs = {w["slug"]: w["role"] for w in out["workspaces"]}
    assert slugs == {client.slug: "analyst", other_client.slug: "viewer"}
    tok = out["token"]

    a = (await anon.get("/v1/assets", headers=_h(tok, client.slug))).json()
    b = (await anon.get("/v1/assets", headers=_h(tok, str(other_client.tenant_id)))).json()
    assert [x["value"] for x in a["items"]] == ["Alpha Bank"]
    assert [x["value"] for x in b["items"]] == ["Beta Pay"]

    # Viewer cannot write; no header / foreign workspace is refused.
    r = await anon.post(
        "/v1/assets", json={"type": "brand", "value": "X"}, headers=_h(tok, other_client.slug)
    )
    assert r.status_code == 403
    assert (await anon.get("/v1/assets", headers=_h(tok))).status_code == 400
    assert (await anon.get("/v1/assets", headers=_h(tok, "nope-ws"))).status_code == 403

    ws = (await anon.get("/v1/workspace", headers=_h(tok, client.slug))).json()
    assert ws["slug"] == client.slug and ws["auth"] == "user" and ws["role"] == "analyst"
    summary = (await anon.get("/v1/workspace/summary", headers=_h(tok, client.slug))).json()
    assert summary["open"] == 0 and summary["collector_errors"] == 0

    # Logout kills the token.
    assert (await anon.post("/v1/auth/logout", headers=_h(tok))).status_code == 204
    assert (await anon.get("/v1/auth/me", headers=_h(tok))).status_code == 401


async def test_wrong_password_and_lockout(anon):
    email = _email()
    await create_user(email, password=PW)
    for _ in range(10):
        r = await anon.post("/v1/auth/login", json={"email": email, "password": "nope-nope-nope"})
        assert r.status_code == 401
    r = await anon.post("/v1/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 429


async def test_members_flow_temp_password_and_guards(client, anon):
    admin_email = _email()
    admin, _ = await create_user(admin_email, password=PW)
    await add_member(admin.id, client.tenant_id, Role.ADMIN)
    tok = (await _login(anon, admin_email))["token"]
    h = _h(tok, client.slug)

    new_email = _email()
    r = await anon.post(
        "/v1/workspace/members", json={"email": new_email, "role": "analyst"}, headers=h
    )
    assert r.status_code == 201
    added = r.json()
    assert added["temp_password"]

    members = (await anon.get("/v1/workspace/members", headers=h)).json()
    assert {m["email"]: m["role"] for m in members} == {admin_email: "admin", new_email: "analyst"}

    # New user signs in with the temp password and must change it.
    first = await _login(anon, new_email, added["temp_password"])
    assert first["user"]["must_change_password"]
    r = await anon.post(
        "/v1/auth/password",
        json={"current_password": added["temp_password"], "new_password": "a-new-long-password"},
        headers=_h(first["token"]),
    )
    assert r.status_code == 204
    me = (await anon.get("/v1/auth/me", headers=_h(first["token"]))).json()
    assert not me["user"]["must_change_password"]

    # Guards: not yourself, keep one admin, analysts cannot manage members.
    r = await anon.delete(f"/v1/workspace/members/{admin.id}", headers=h)
    assert r.status_code == 400
    r = await anon.get("/v1/workspace/members", headers=_h(first["token"], client.slug))
    assert r.status_code == 403
    r = await anon.patch(
        f"/v1/workspace/members/{added['user_id']}", json={"role": "viewer"}, headers=h
    )
    assert r.json()["role"] == "viewer"
    assert (
        await anon.delete(f"/v1/workspace/members/{added['user_id']}", headers=h)
    ).status_code == 204

    # API-key admins can manage members too.
    assert (await client.get("/v1/workspace/members")).status_code == 200


async def test_platform_admin_creates_and_deletes_workspace(client, anon):
    email = _email()
    await create_user(email, password=PW, platform_admin=True)
    tok = (await _login(anon, email))["token"]
    slug = f"ws-{uuid.uuid4().hex[:8]}"
    r = await anon.post(
        "/v1/platform/workspaces", json={"name": "Gamma", "slug": slug}, headers=_h(tok)
    )
    assert r.status_code == 201, r.text
    assert (
        await anon.post(
            "/v1/platform/workspaces", json={"name": "G", "slug": slug}, headers=_h(tok)
        )
    ).status_code == 400

    # Platform admin may open any workspace (even without membership) as admin.
    ws = (await anon.get("/v1/workspace", headers=_h(tok, client.slug))).json()
    assert ws["role"] == "admin"
    cols = (await anon.get("/v1/collectors", headers=_h(tok, slug))).json()
    assert len(cols) > 10  # schedules seeded
    await anon.post("/v1/assets", json={"type": "brand", "value": "Gamma"}, headers=_h(tok, slug))

    listed = [
        w["slug"] for w in (await anon.get("/v1/platform/workspaces", headers=_h(tok))).json()
    ]
    assert slug in listed and client.slug in listed

    assert (
        await anon.delete(f"/v1/platform/workspaces/{slug}?confirm=x", headers=_h(tok))
    ).status_code == 400
    assert (
        await anon.delete(f"/v1/platform/workspaces/{slug}?confirm={slug}", headers=_h(tok))
    ).status_code == 204
    assert (await anon.get("/v1/workspace", headers=_h(tok, slug))).status_code == 403

    # Ordinary users cannot use platform routes.
    other = _email()
    await create_user(other, password=PW)
    t2 = (await _login(anon, other))["token"]
    assert (await anon.get("/v1/platform/workspaces", headers=_h(t2))).status_code == 403


async def test_daily_limits(client):
    r = await client.patch("/v1/workspace", json={"limits": {"llm_calls_per_day": 2}})
    assert r.status_code == 200 and r.json()["limits"]["llm_calls_per_day"] == 2
    assert await usage.take(client.tenant_id, "llm_calls_per_day") == 1
    assert await usage.take(client.tenant_id, "llm_calls_per_day", 5) == 1
    assert await usage.take(client.tenant_id, "llm_calls_per_day") == 0
    assert (await client.get("/v1/workspace")).json()["usage_today"]["llm_calls_per_day"] == 2
    # unlimited kinds always grant
    assert await usage.take(client.tenant_id, "sandbox_pages_per_day", 50) == 50
    bad = await client.patch("/v1/workspace", json={"limits": {"llm_calls_per_day": -1}})
    assert bad.status_code == 400


async def test_api_keys_from_the_dashboard(client, other_client, make_client, anon):
    r = await client.post("/v1/workspace/api-keys", json={"name": "SIEM", "role": "viewer"})
    assert r.status_code == 201
    made = r.json()
    assert made["key"].startswith("kpa_") and made["role"] == "viewer"

    # The new key works, only in its own workspace, with its own role.
    h = {"X-API-Key": made["key"]}
    assert (await anon.get("/v1/workspace", headers=h)).json()["slug"] == client.slug
    blocked = await anon.post("/v1/assets", json={"type": "brand", "value": "X"}, headers=h)
    assert blocked.status_code == 403

    keys = (await client.get("/v1/workspace/api-keys")).json()
    assert {k["name"] for k in keys} >= {"test", "SIEM"}
    assert "key" not in keys[0] and "key_hash" not in keys[0]
    assert sum(k["current"] for k in keys) == 1
    assert made["id"] not in {
        k["id"] for k in (await other_client.get("/v1/workspace/api-keys")).json()
    }

    # Other workspaces cannot revoke it; you cannot revoke the key you are using.
    assert (await other_client.delete(f"/v1/workspace/api-keys/{made['id']}")).status_code == 404
    current = next(k for k in keys if k["current"])
    assert (await client.delete(f"/v1/workspace/api-keys/{current['id']}")).status_code == 400

    assert (await client.delete(f"/v1/workspace/api-keys/{made['id']}")).status_code == 204
    assert (await anon.get("/v1/workspace", headers=h)).status_code == 401

    # Analysts cannot manage keys.
    analyst = await make_client(Role.ANALYST, slug=client.slug)
    assert (await analyst.get("/v1/workspace/api-keys")).status_code == 403
