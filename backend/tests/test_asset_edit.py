"""PATCH /v1/assets/{id}: edit value, attributes, criticality; scan consent is protected."""

from koopa.core.models.enums import Role
from koopa.modules.surface.authz import ATTESTATION


async def _asset(client, **body):
    r = await client.post("/v1/assets", json=body)
    assert r.status_code == 201, r.text
    return r.json()


async def test_edit_brand_replaces_keywords(client):
    a = await _asset(
        client, type="brand", value="Acme", attributes={"aliases": ["A"], "keywords": ["x", "y"]}
    )
    r = await client.patch(
        f"/v1/assets/{a['id']}", json={"attributes": {"keywords": ["z"]}, "criticality": 4}
    )
    assert r.status_code == 200, r.text
    assert (r.json()["attributes"], r.json()["criticality"]) == ({"keywords": ["z"]}, 4)


async def test_consent_kept_on_attr_edit_dropped_on_rename(client):
    a = await _asset(client, type="domain", value="edit-me.example", criticality=5)
    ok = await client.post(
        f"/v1/surface/assets/{a['id']}/authorize", json={"attestation": ATTESTATION}
    )
    assert ok.status_code == 201
    # Attributes cannot grant or remove consent; the existing consent stays.
    r = await client.patch(
        f"/v1/assets/{a['id']}", json={"attributes": {"note": "hi", "scan_authorized": False}}
    )
    assert r.json()["attributes"]["scan_authorized"] is True
    assert r.json()["attributes"]["note"] == "hi"
    # A new value is a different domain: consent does not carry over.
    r = await client.patch(f"/v1/assets/{a['id']}", json={"value": "other.example"})
    assert r.json()["value"] == "other.example"
    assert "scan_authorized" not in r.json()["attributes"]


async def test_rename_clash_missing_and_viewer(client, make_client):
    a = await _asset(client, type="keyword", value="one")
    await _asset(client, type="keyword", value="two")
    r = await client.patch(f"/v1/assets/{a['id']}", json={"value": "two"})
    assert r.status_code == 409
    r = await client.patch("/v1/assets/00000000-0000-0000-0000-000000000000", json={})
    assert r.status_code == 404
    viewer = await make_client(Role.VIEWER, slug=client.slug)
    assert (await viewer.patch(f"/v1/assets/{a['id']}", json={"value": "x"})).status_code == 403
