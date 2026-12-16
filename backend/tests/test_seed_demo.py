"""Offline ``koopa seed-demo`` fills every dashboard list endpoint."""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from koopa.demo.seed import reset_demo_tenant, seed_demo


async def test_seed_idempotent_counts():
    a = await seed_demo(slug="demo-seed-a", name="Demo Bank", reset=True)
    b = await seed_demo(slug="demo-seed-a", name="Demo Bank", reset=False)
    assert a.counts["assets"] == b.counts["assets"]
    assert a.counts["findings"] == b.counts["findings"]
    assert a.counts["fraud_reports"] == b.counts["fraud_reports"]
    assert a.counts["cases"] == b.counts["cases"]
    assert a.counts["detection_rules"] == b.counts["detection_rules"]
    assert a.counts["ai_scans"] == b.counts["ai_scans"]
    assert a.counts["collector_schedules"] == b.counts["collector_schedules"]
    assert a.counts["findings"] >= 1
    assert a.counts["fraud_reports"] >= 1


async def test_dashboard_endpoints_nonempty(app):
    summary = await seed_demo(slug="demo-seed-dash", name="Demo Bank", reset=True)
    key = summary.api_key
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"X-API-Key": key},
    ) as client:
        checks = [
            ("GET", "/v1/assets", None),
            ("GET", "/v1/findings?limit=25", None),
            ("GET", "/v1/cases?limit=100", None),
            ("GET", "/v1/graph/clusters?min_size=2&min_weight=0&limit=50", None),
            ("GET", "/v1/fraud/numbers?limit=10", None),
            ("GET", "/v1/fraud/reports?limit=20", None),
            ("GET", "/v1/detection/coverage", None),
            ("GET", "/v1/detection/rules?limit=50", None),
            ("GET", "/v1/ai_threats/watchlist", None),
            ("GET", "/v1/ai_threats/scans?limit=100", None),
            ("GET", "/v1/collectors", None),
            ("GET", "/v1/alerts/channels", None),
            ("GET", "/v1/alerts/rules", None),
            ("POST", "/v1/analyst/briefing", {"days": 30, "narrative": False}),
        ]
        for method, path, body in checks:
            if method == "GET":
                r = await client.get(path)
            else:
                r = await client.post(path, json=body)
            assert r.status_code == 200, f"{path}: {r.status_code} {r.text[:200]}"
            data = r.json()
            if path.startswith("/v1/collectors") or path.startswith("/v1/alerts/"):
                assert isinstance(data, list) and len(data) >= 1
            elif path.startswith("/v1/graph/clusters"):
                items = data.get("clusters") or data.get("items") or data
                assert len(items) >= 1, path
            elif path.startswith("/v1/detection/coverage"):
                assert data.get("summary") or data.get("techniques") or data.get("gaps") is not None
            elif path.startswith("/v1/analyst/briefing"):
                digest = data.get("digest") or {}
                assert digest.get("totals", {}).get("active_findings", 0) >= 1
            elif "items" in data:
                assert data["total"] >= 1 or len(data["items"]) >= 1, path
            else:
                assert data, path


async def test_reset_refuses_non_demo_slug():
    with pytest.raises(ValueError, match="refuse"):
        await reset_demo_tenant("prod-bank")


async def test_rls_hides_demo_from_other_tenant(app, other_client):
    summary = await seed_demo(slug="demo-seed-rls", name="Demo Bank", reset=True)
    # other_client is a separate tenant
    r = await other_client.get("/v1/findings")
    assert r.status_code == 200
    assert r.json()["total"] == 0
    r = await other_client.get("/v1/assets")
    assert r.json()["total"] == 0
    # demo key still sees data
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"X-API-Key": summary.api_key},
    ) as client:
        assert (await client.get("/v1/findings")).json()["total"] >= 1
