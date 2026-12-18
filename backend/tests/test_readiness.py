"""Collector readiness: optional schedules and API list metadata."""

from __future__ import annotations

from koopa.collectors.readiness import collector_need, default_enabled_for_new
from koopa.db import tenant_session
from koopa.scheduler.service import ensure_schedules


def test_optional_collectors_disabled_without_credentials(monkeypatch):
    monkeypatch.delenv("KOOPA_TELEGRAM_API_ID", raising=False)
    monkeypatch.delenv("KOOPA_TELEGRAM_API_HASH", raising=False)
    monkeypatch.delenv("KOOPA_GITHUB_TOKEN", raising=False)
    assert default_enabled_for_new("fraud.telegram") is False
    assert default_enabled_for_new("darkweb.telegram") is False
    assert default_enabled_for_new("identity.hibp") is False
    assert default_enabled_for_new("identity.secret-leaks") is False
    assert default_enabled_for_new("surface.http-probe", assets=[]) is False
    assert default_enabled_for_new("surface.vuln-scan", assets=[]) is False


def test_surface_enabled_with_authorized_domain():
    assets = [
        {
            "type": "domain",
            "value": "bank.example",
            "attributes": {"scan_authorized": True},
        }
    ]
    assert collector_need("surface.http-probe", assets=assets) is None
    assert default_enabled_for_new("surface.http-probe", assets=assets) is True


async def test_ensure_schedules_disables_surface_without_auth(client):
    async with tenant_session(client.tenant_id) as s:
        rows = await ensure_schedules(s, client.tenant_id)
    http = next(r for r in rows if r.collector_name == "surface.http-probe")
    vuln = next(r for r in rows if r.collector_name == "surface.vuln-scan")
    assert http.enabled is False
    assert vuln.enabled is False


async def test_list_collectors_configured_first(client):
    r = await client.get("/v1/collectors")
    assert r.status_code == 200
    items = r.json()
    assert all("ready" in c and "need" in c for c in items)
    configured = [c for c in items if c["ready"]]
    unconfigured = [c for c in items if not c["ready"]]
    assert configured
    assert unconfigured
    assert items.index(configured[-1]) < items.index(unconfigured[0])
    surface = next(c for c in items if c["name"] == "surface.http-probe")
    assert surface["ready"] is False
    assert surface["need"]


async def test_run_unconfigured_returns_400(client):
    resp = await client.post("/v1/collectors/surface.http-probe/run")
    assert resp.status_code == 400
    detail = resp.json()["detail"].lower()
    assert "authorised" in detail or "author" in detail
