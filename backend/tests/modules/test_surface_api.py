"""Attack Surface HTTP API (RLS, authorisation, inventory)."""

import uuid

from sqlalchemy import func, select

from koopa.collectors import CollectorContext
from koopa.core.models.enums import Role
from koopa.db import tenant_session
from koopa.modules.surface import service
from koopa.modules.surface.authz import ATTESTATION
from koopa.modules.surface.collectors import SurfaceHttpProbeCollector
from koopa.modules.surface.models import SurfaceAuditEvent


async def _asset(client, **kwargs):
    r = await client.post("/v1/assets", json=kwargs)
    assert r.status_code == 201, r.text
    return r.json()


async def test_status_and_authorize_revoke(client, make_client):
    a = await _asset(client, type="domain", value="demobank.com.pk", criticality=5)
    st = (await client.get("/v1/surface/status")).json()
    assert st["attestation_required"] == ATTESTATION
    assert "binaries" in st

    viewer = await make_client(Role.VIEWER, slug=client.slug)
    bad = await viewer.post(
        f"/v1/surface/assets/{a['id']}/authorize",
        json={"attestation": "wrong"},
    )
    assert bad.status_code == 403

    wrong = await client.post(
        f"/v1/surface/assets/{a['id']}/authorize",
        json={"attestation": "I do not own this"},
    )
    assert wrong.status_code == 400

    ok = await client.post(
        f"/v1/surface/assets/{a['id']}/authorize",
        json={"attestation": ATTESTATION},
    )
    assert ok.status_code == 201
    body = ok.json()
    assert body["asset"]["scan_authorized"] is True
    assert body["audit_id"]

    rev = await client.post(f"/v1/surface/assets/{a['id']}/revoke")
    assert rev.status_code == 201
    assert rev.json()["asset"]["scan_authorized"] is False


async def test_rls_inventory_empty_for_other_tenant(client, other_client):
    await _asset(client, type="domain", value="demobank.com.pk", criticality=5)
    tenant_id = client.tenant_id
    async with tenant_session(tenant_id) as session:
        await service.upsert_host(
            session,
            tenant_id,
            "portal.demobank.com.pk",
            "demobank.com.pk",
            addresses=["203.0.113.10"],
        )

    mine = (await client.get("/v1/surface/inventory")).json()
    assert mine["total"] >= 1

    other = (await other_client.get("/v1/surface/inventory")).json()
    assert other["total"] == 0


async def test_unauthorized_scan_refusal(client):
    await _asset(client, type="domain", value="demobank.com.pk", criticality=5)
    scan = await client.post("/v1/surface/scan", json={"collectors": ["surface.http-probe"]})
    assert scan.status_code == 200
    assert scan.json()["authorized_assets"] == 0

    col = SurfaceHttpProbeCollector()
    ctx = CollectorContext(
        tenant_id=client.tenant_id,
        assets=[
            {
                "id": str(uuid.uuid4()),
                "type": "domain",
                "value": "demobank.com.pk",
                "attributes": {},
                "criticality": 5,
            }
        ],
        config={},
    )
    events = [e async for e in col.run(ctx)]
    assert events == []


async def test_inventory_and_exposures_after_seed_like_inserts(client):
    a = await _asset(client, type="domain", value="demobank.com.pk", criticality=5)
    tenant_id = client.tenant_id
    async with tenant_session(tenant_id) as session:
        host, _ = await service.upsert_host(
            session,
            tenant_id,
            "portal.demobank.com.pk",
            "demobank.com.pk",
            addresses=["203.0.113.10"],
            matched_asset_id=uuid.UUID(a["id"]),
        )
        await service.store_exposure(
            session,
            tenant_id,
            category="vulnerable-service",
            source="surface.vuln-scan",
            title="Demo CVE on portal",
            detail="CVE-2024-34001",
            dedupe_key="cve:portal",
            host_id=host.id,
            cve_id="CVE-2024-34001",
            in_kev=True,
            epss=0.55,
            matched_asset_id=uuid.UUID(a["id"]),
        )
        await session.flush()
        host_id = host.id

    inv = (await client.get("/v1/surface/inventory?root_domain=demobank.com.pk")).json()
    assert inv["total"] >= 1
    assert inv["items"][0]["fqdn"] == "portal.demobank.com.pk"

    exps = (await client.get("/v1/surface/exposures?kev=true")).json()
    assert exps["total"] >= 1
    assert exps["items"][0]["in_kev"] is True

    detail = (await client.get(f"/v1/surface/hosts/{host_id}")).json()
    assert detail["host"]["fqdn"] == "portal.demobank.com.pk"
    assert detail["exposures"]


async def test_authorize_audit_row_persisted(client):
    a = await _asset(client, type="ip_range", value="203.0.113.0/24", criticality=4)
    await client.post(
        f"/v1/surface/assets/{a['id']}/authorize",
        json={"attestation": ATTESTATION},
    )
    async with tenant_session(client.tenant_id) as session:
        n = await session.scalar(
            select(func.count())
            .select_from(SurfaceAuditEvent)
            .where(SurfaceAuditEvent.action == "authorize")
        )
        assert (n or 0) >= 1


async def test_asset_api_strips_scan_authorized_bypass(client):
    created = await client.post(
        "/v1/assets",
        json={
            "type": "domain",
            "value": "bypass.demobank.com.pk",
            "criticality": 5,
            "attributes": {
                "scan_authorized": True,
                "scan_attestation": ATTESTATION,
                "label": "keep-me",
            },
        },
    )
    assert created.status_code == 201
    body = created.json()
    assert body["attributes"].get("scan_authorized") is not True
    assert "scan_attestation" not in body["attributes"]
    assert body["attributes"].get("label") == "keep-me"

    # Legitimate authorize still works.
    ok = await client.post(
        f"/v1/surface/assets/{body['id']}/authorize",
        json={"attestation": ATTESTATION},
    )
    assert ok.status_code == 201
    assert ok.json()["asset"]["scan_authorized"] is True

    # Re-upsert via assets API cannot clear or forge consent.
    again = await client.post(
        "/v1/assets",
        json={
            "type": "domain",
            "value": "bypass.demobank.com.pk",
            "criticality": 4,
            "attributes": {"scan_authorized": False, "label": "updated"},
        },
    )
    assert again.status_code == 201
    attrs = again.json()["attributes"]
    assert attrs.get("scan_authorized") is True
    assert attrs.get("label") == "updated"
