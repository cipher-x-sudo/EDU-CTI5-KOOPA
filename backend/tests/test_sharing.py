"""STIX / TAXII / MISP sharing: mapping, filters, RLS, TAXII client roundtrip."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient

from koopa.core.models import Entity, Finding, FindingEntity
from koopa.core.models.enums import TLP, EntityType, FindingStatus, Module
from koopa.db import tenant_session
from koopa.sharing.push import FakeMispClient, push_misp_event
from koopa.sharing.query import FindingBundle, load_findings, sanitize_public_evidence
from koopa.sharing.stix import confidence_100, object_type_counts, stix_id


async def _seed_finding(
    tenant_id: uuid.UUID,
    *,
    severity: str = "high",
    confidence: float = 0.9,
    status: str = "new",
    tlp: str | None = None,
    category: str = "lookalike-domain",
    value: str = "evil-bank.example",
    etype: str = EntityType.DOMAIN.value,
    title: str = "Lookalike",
) -> Finding:
    async with tenant_session(tenant_id) as s:
        ent = Entity(
            tenant_id=tenant_id,
            type=etype,
            value=value,
            key=value.lower(),
            attributes={},
            sources={"test": datetime.now(UTC).isoformat()},
        )
        s.add(ent)
        await s.flush()
        finding = Finding(
            tenant_id=tenant_id,
            module=Module.BRAND.value,
            category=category,
            title=title,
            description="test",
            severity=severity,
            risk_score=80 if severity in ("high", "critical") else 40,
            confidence=confidence,
            status=status,
            tlp=tlp,
            dedupe_key=uuid.uuid4().hex,
            primary_entity_id=ent.id,
            match={},
            evidence={"dns": {"A": ["1.2.3.4"]}, "notes": "secret analyst note", "raw": "BODY"},
            risk_factors={},
        )
        s.add(finding)
        await s.flush()
        s.add(FindingEntity(tenant_id=tenant_id, finding_id=finding.id, entity_id=ent.id))
        await s.flush()
        fid = finding.id
    async with tenant_session(tenant_id) as s:
        return await s.get(Finding, fid)


def test_deterministic_stix_ids():
    tid = uuid.uuid4()
    a = stix_id("indicator", tid, "finding:abc")
    b = stix_id("indicator", tid, "finding:abc")
    assert a == b and a.startswith("indicator--")
    assert confidence_100(0.75) == 75


def test_sanitize_strips_secrets_and_notes():
    cleaned = sanitize_public_evidence(
        {"dns": {"A": ["1.1.1.1"]}, "notes": "internal", "api_token": "x", "html": "<b>"}
    )
    assert "dns" in cleaned
    assert "notes" not in cleaned
    assert "api_token" not in cleaned
    assert "html" not in cleaned


async def test_tlp_red_never_exported(client):
    tid = client.tenant_id
    await _seed_finding(tid, tlp=TLP.RED.value, value="red.example")
    await _seed_finding(tid, tlp=TLP.AMBER.value, value="amber.example")
    async with tenant_session(tid) as s:
        bundles = await load_findings(s, tenant_default_tlp="amber", collection="all")
    assert all(b.tlp != "red" for b in bundles)
    assert any(b.primary and b.primary.value == "amber.example" for b in bundles)
    assert not any(b.primary and b.primary.value == "red.example" for b in bundles)


async def test_tenant_default_tlp_applies_when_finding_tlp_null(client):
    """NULL finding.tlp inherits tenant default; explicit RED never exports."""
    from sqlalchemy.orm.attributes import flag_modified

    from koopa.core.models import Tenant
    from koopa.db import admin_session
    from koopa.sharing.stix import build_bundle

    tid = client.tenant_id

    async def _set_default(tlp: str) -> None:
        async with admin_session() as s:
            tenant = await s.get(Tenant, tid)
            assert tenant is not None
            settings = dict(tenant.settings or {})
            sharing = dict(settings.get("sharing") or {})
            sharing["default_tlp"] = tlp
            settings["sharing"] = sharing
            tenant.settings = settings
            flag_modified(tenant, "settings")

    await _set_default("amber+strict")
    await _seed_finding(tid, tlp=None, value="inherit-strict.example")
    await _seed_finding(tid, tlp=TLP.RED.value, value="explicit-red.example")

    await _set_default("green")
    await _seed_finding(tid, tlp=None, value="inherit-green.example")

    async with tenant_session(tid) as s:
        bundles = await load_findings(s, tenant_default_tlp="green", collection="all")
    values = {b.primary.value: b.tlp for b in bundles if b.primary}
    assert values.get("inherit-strict.example") == "green"
    assert values.get("inherit-green.example") == "green"
    assert "explicit-red.example" not in values

    await _set_default("amber+strict")
    await _seed_finding(tid, tlp=None, value="inherit-amber-strict.example")
    async with tenant_session(tid) as s:
        bundles = await load_findings(s, tenant_default_tlp="amber+strict", collection="all")
    hit = next(
        b for b in bundles if b.primary and b.primary.value == "inherit-amber-strict.example"
    )
    assert hit.tlp == "amber+strict"
    bundle = build_bundle(
        [hit],
        tenant_id=tid,
        tenant_name="T",
        public_url="http://test",
        default_tlp="amber+strict",
    )
    names = {
        o.get("name")
        for o in bundle["objects"]
        if o.get("type") == "marking-definition" and o.get("definition_type") == "tlp"
    }
    assert "TLP:AMBER+STRICT" in names


async def test_stix_bundle_and_validation(client):
    tid = client.tenant_id
    await _seed_finding(tid, value="phish-hbl.example", category="phishing-site")
    r = await client.get("/v1/sharing/stix/bundle")
    assert r.status_code == 200
    bundle = r.json()
    assert bundle["type"] == "bundle"
    assert "indicator" in object_type_counts(bundle)
    # No leaked evidence secrets
    blob = json.dumps(bundle)
    assert "secret analyst note" not in blob
    assert "BODY" not in blob
    # stix2 parse when available
    stix2 = pytest.importorskip("stix2")
    parsed = stix2.parse(bundle, allow_custom=True)
    assert parsed["type"] == "bundle"
    # deterministic re-export
    r2 = await client.get("/v1/sharing/stix/bundle")
    ids1 = sorted(o["id"] for o in bundle["objects"] if o["type"] == "indicator")
    ids2 = sorted(o["id"] for o in r2.json()["objects"] if o["type"] == "indicator")
    assert ids1 == ids2


async def test_indicators_collection_thresholds(client):
    tid = client.tenant_id
    await _seed_finding(tid, severity="high", confidence=0.9, value="hi.example")
    await _seed_finding(tid, severity="low", confidence=0.9, value="lo.example")
    await _seed_finding(tid, severity="high", confidence=0.5, value="weak.example")
    await _seed_finding(
        tid,
        severity="high",
        confidence=0.9,
        status=FindingStatus.RESOLVED.value,
        value="done.example",
    )
    async with tenant_session(tid) as s:
        inds = await load_findings(s, tenant_default_tlp="amber", collection="indicators")
    values = {b.primary.value for b in inds if b.primary}
    assert "hi.example" in values
    assert "lo.example" not in values
    assert "weak.example" not in values
    assert "done.example" not in values


async def test_misp_and_csv(client):
    tid = client.tenant_id
    await _seed_finding(tid, value="csv-domain.example")
    misp = await client.get("/v1/sharing/misp/event")
    assert misp.status_code == 200
    counts = misp.json()["x_koopa_meta"]["attribute_counts"]
    assert counts["_attributes"] >= 1
    csv_r = await client.get("/v1/sharing/iocs.csv")
    assert csv_r.status_code == 200
    assert "csv-domain.example" in csv_r.text
    assert "domain" in csv_r.text


async def test_taxii_discovery_and_objects(client):
    tid = client.tenant_id
    await _seed_finding(tid, value="taxii-lookalike.example")
    key = client.headers["X-API-Key"]
    async with AsyncClient(
        transport=ASGITransport(app=await _app()),
        base_url="http://test",
        headers={"Authorization": f"Bearer {key}"},
    ) as c:
        disc = await c.get("/taxii2/")
        assert disc.status_code == 200
        assert "application/taxii+json" in disc.headers.get("content-type", "")
        assert disc.json()["api_roots"]
        cols = await c.get("/taxii2/koopa/collections/")
        assert {x["id"] for x in cols.json()["collections"]} == {
            "koopa-indicators",
            "koopa-all",
        }
        objs = await c.get("/taxii2/koopa/collections/koopa-all/objects/?limit=50")
        assert objs.status_code == 200
        body = objs.json()
        assert "objects" in body
        assert any(o.get("type") == "indicator" for o in body["objects"]) or any(
            o.get("type") == "identity" for o in body["objects"]
        )


async def _app():
    from koopa.main import create_app

    return create_app()


async def test_taxii_rls_isolation(client, other_client):
    await _seed_finding(client.tenant_id, value="only-a.example")
    await _seed_finding(other_client.tenant_id, value="only-b.example")
    a = await client.get("/taxii2/koopa/collections/koopa-all/objects/")
    b = await other_client.get("/taxii2/koopa/collections/koopa-all/objects/")
    text_a = json.dumps(a.json())
    text_b = json.dumps(b.json())
    assert "only-a.example" in text_a
    assert "only-b.example" not in text_a
    assert "only-b.example" in text_b
    assert "only-a.example" not in text_b


async def test_misp_push_idempotent():
    tid = uuid.uuid4()
    ent = Entity(
        id=uuid.uuid4(),
        tenant_id=tid,
        type=EntityType.DOMAIN.value,
        value="push.example",
        key="push.example",
        attributes={},
        sources={},
    )
    finding = Finding(
        id=uuid.uuid4(),
        tenant_id=tid,
        module=Module.BRAND.value,
        category="lookalike-domain",
        title="Push",
        description="",
        severity="high",
        risk_score=80,
        confidence=0.9,
        status="new",
        tlp="amber",
        dedupe_key="push-key",
        primary_entity_id=ent.id,
        match={},
        evidence={},
        risk_factors={},
    )
    bundle = FindingBundle(finding=finding, entities=[ent], primary=ent, tlp="amber")
    fake = FakeMispClient()
    r1 = await push_misp_event(
        misp_url="https://misp.example",
        api_key="k",
        bundles=[bundle],
        tenant_id=tid,
        tenant_name="Demo",
        default_tlp="amber",
        client=fake,
    )
    r2 = await push_misp_event(
        misp_url="https://misp.example",
        api_key="k",
        bundles=[bundle],
        tenant_id=tid,
        tenant_name="Demo",
        default_tlp="amber",
        client=fake,
    )
    assert r1["uuid"] == r2["uuid"]
    assert r1["action"] == "created"
    assert r2["action"] == "updated"
    assert len(fake.by_uuid) == 1


async def test_sharing_config_tlp_default(client):
    r = await client.get("/v1/sharing/config")
    assert r.status_code == 200
    assert r.json()["default_tlp"] == "amber"
    bad = await client.put("/v1/sharing/config", json={"default_tlp": "red"})
    assert bad.status_code == 422
    ok = await client.put("/v1/sharing/config", json={"default_tlp": "green"})
    assert ok.status_code == 200
    assert ok.json()["default_tlp"] == "green"


async def test_taxii_object_limit_and_stable_cursor(client):
    """``limit`` counts STIX objects; ``next`` is a stable (modified, id) cursor."""
    from koopa.sharing.taxii import decode_cursor, encode_cursor, object_sort_key

    tid = client.tenant_id
    for i in range(6):
        await _seed_finding(tid, value=f"page-{i}.example", title=f"Page {i}")

    key = client.headers["X-API-Key"]
    async with AsyncClient(
        transport=ASGITransport(app=await _app()),
        base_url="http://test",
        headers={"Authorization": f"Bearer {key}"},
    ) as c:
        first = await c.get("/taxii2/koopa/collections/koopa-all/objects/", params={"limit": 3})
        assert first.status_code == 200
        body1 = first.json()
        assert len(body1["objects"]) == 3
        assert body1.get("more") is True
        assert body1.get("next")
        cursor = decode_cursor(body1["next"])
        assert cursor is not None
        assert object_sort_key(body1["objects"][-1]) == cursor

        second = await c.get(
            "/taxii2/koopa/collections/koopa-all/objects/",
            params={"limit": 3, "next": body1["next"]},
        )
        body2 = second.json()
        assert len(body2["objects"]) == 3
        ids1 = [o["id"] for o in body1["objects"]]
        ids2 = [o["id"] for o in body2["objects"]]
        assert set(ids1).isdisjoint(ids2)
        # Cursor page stays after the previous last object
        assert all(object_sort_key(o) > cursor for o in body2["objects"])

        # Re-fetch page 1: same ids (stable under no concurrent writes)
        again = await c.get("/taxii2/koopa/collections/koopa-all/objects/", params={"limit": 3})
        assert [o["id"] for o in again.json()["objects"]] == ids1

    # encode/decode roundtrip
    k = ("2024-01-01T00:00:00.000Z", "indicator--abc")
    assert decode_cursor(encode_cursor(k)) == k


async def test_taxii2_client_roundtrip(client):
    """Real taxii2-client.v21 Server → ApiRoot → Collection → get_objects (+ pages).

    Uvicorn runs in a *subprocess* so asyncpg engines bind to that process's event
    loop. An in-thread Server shares the pytest loop and returns 500s on DB access.
    """
    import os
    import socket
    import subprocess
    import sys
    import time
    import urllib.error
    import urllib.request

    pytest.importorskip("taxii2client")
    from taxii2client.v21 import Server, as_pages

    await _seed_finding(client.tenant_id, value="client-roundtrip.example")
    for i in range(4):
        await _seed_finding(client.tenant_id, value=f"client-page-{i}.example")
    key = client.headers["X-API-Key"]

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    env = os.environ.copy()
    # Absolute TAXII URLs come from KOOPA_PUBLIC_URL; point them at this subprocess,
    # not a sibling docker API that would reject the test-DB key.
    public = f"http://127.0.0.1:{port}"
    env["KOOPA_PUBLIC_URL"] = public
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "koopa.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "error",
        ],
        env=env,
        cwd=os.path.dirname(os.path.dirname(__file__)),  # backend/
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    discovery = f"{public}/taxii2/"
    deadline = time.time() + 20
    ready = False
    while time.time() < deadline:
        if proc.poll() is not None:
            pytest.fail(f"uvicorn exited early with code {proc.returncode}")
        try:
            req = urllib.request.Request(discovery, method="GET")
            with urllib.request.urlopen(req, timeout=0.5) as resp:  # noqa: S310 — localhost
                resp.read(64)
        except urllib.error.HTTPError as exc:
            # 401/403/406 mean the app is up (auth or Accept negotiation).
            try:
                exc.read()
            finally:
                exc.close()
            if exc.code in (401, 403, 406):
                ready = True
                break
        except OSError:
            pass
        else:
            ready = True
            break
        time.sleep(0.1)
    if not ready:
        proc.terminate()
        proc.wait(timeout=5)
        pytest.fail("uvicorn did not become ready")

    try:
        # taxii2-client only sets Basic auth when both user and password are truthy.
        # KOOPA Basic auth uses password as the API key (user may be any non-empty string).
        taxii = Server(discovery, user="taxii", password=key, verify=False)
        assert taxii.title
        assert taxii.api_roots
        root = taxii.api_roots[0]
        collections = {c.id: c for c in root.collections}
        assert "koopa-indicators" in collections
        assert "koopa-all" in collections
        coll = collections["koopa-all"]
        page = coll.get_objects(limit=2)
        assert "objects" in page
        assert 0 < len(page["objects"]) <= 2
        seen: list[str] = []
        for chunk in as_pages(coll.get_objects, per_request=2):
            for obj in chunk.get("objects") or []:
                seen.append(obj["id"])
        assert seen
        assert len(seen) == len(set(seen))
        assert any(
            x.startswith(("indicator--", "identity--", "domain-name--", "url--")) for x in seen
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


async def test_scheduled_misp_push_only_opted_in_tenants(client, other_client, monkeypatch):
    from sqlalchemy.orm.attributes import flag_modified

    from koopa.core.models import Tenant
    from koopa.db import admin_session
    from koopa.sharing import jobs
    from koopa.sharing.push import encrypt_misp_key

    await _seed_finding(client.tenant_id, value="sched-push.example")
    async with admin_session() as s:
        for tid, enabled in ((client.tenant_id, True), (other_client.tenant_id, False)):
            t = await s.get(Tenant, tid)
            t.settings = {
                **(t.settings or {}),
                "sharing": {"misp_url": "http://misp", "misp_push_enabled": enabled},
                "sharing_secrets": {"misp_api_key": encrypt_misp_key("k" * 40)},
            }
            flag_modified(t, "settings")
        await s.commit()
    enabled = type("S", (), {"misp_push_enabled": True})()
    monkeypatch.setattr(jobs, "get_sharing_settings", lambda: enabled)

    calls = []

    async def fake_push(**kw):
        calls.append(kw)
        if kw["tenant_id"] == client.tenant_id:
            return {"action": "created", "uuid": "u"}
        raise AssertionError("pushed a tenant that did not opt in")

    counts = await jobs.push_misp_all_tenants(push=fake_push)
    mine = [c for c in calls if c["tenant_id"] == client.tenant_id]
    assert len(mine) == 1 and mine[0]["api_key"] == "k" * 40
    assert any(b.finding.title == "Lookalike" for b in mine[0]["bundles"])
    assert counts["pushed"] >= 1


def test_server_misp_key_only_goes_to_server_misp(monkeypatch):
    from koopa.sharing.push import encrypt_misp_key, misp_api_key
    from koopa.sharing.settings import get_sharing_settings

    monkeypatch.setenv("KOOPA_SHARING_MISP_URL", "https://misp-core")
    monkeypatch.setenv("KOOPA_SHARING_MISP_API_KEY", "server-key")
    get_sharing_settings.cache_clear()
    try:
        assert misp_api_key({}, "https://misp-core") == "server-key"
        assert misp_api_key({}, "https://evil.example") is None
        own = {"sharing_secrets": {"misp_api_key": encrypt_misp_key("tenant-key")}}
        assert misp_api_key(own, "https://evil.example") == "tenant-key"
    finally:
        get_sharing_settings.cache_clear()
