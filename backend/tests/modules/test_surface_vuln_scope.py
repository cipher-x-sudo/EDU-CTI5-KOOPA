"""vuln-scan scope filtering and allowlist refusal."""

from __future__ import annotations

import uuid

import pytest

from koopa.collectors import CollectorContext, NotConfigured
from koopa.db import tenant_session
from koopa.modules.surface import service
from koopa.modules.surface.collectors import SurfaceVulnScanCollector
from koopa.modules.surface.nuclei_parse import excluded_tags, load_nuclei_templates


async def test_vuln_scan_only_passes_authorized_hosts(client, monkeypatch, tmp_path):
    tenant_id = client.tenant_id
    allow = tmp_path / "allow.txt"
    allow.write_text("cves/\nssl/\n", encoding="utf-8")

    async with tenant_session(tenant_id) as session:
        await service.upsert_host(
            session,
            tenant_id,
            "portal.demobank.com.pk",
            "demobank.com.pk",
            addresses=["203.0.113.10"],
        )
        await service.upsert_host(
            session,
            tenant_id,
            "www.otherbank.com",
            "otherbank.com",
            addresses=["198.51.100.9"],
        )

    called: dict[str, object] = {}

    async def fake_run_nuclei(urls, *, templates, excluded_tags=None, **_kwargs):
        called["urls"] = list(urls)
        called["templates"] = list(templates)
        called["etags"] = list(excluded_tags or [])
        assert templates, "must never call nuclei without -t templates"
        return []

    monkeypatch.setattr(
        "koopa.modules.surface.collectors.run_nuclei",
        fake_run_nuclei,
    )

    ctx = CollectorContext(
        tenant_id=tenant_id,
        assets=[
            {
                "id": str(uuid.uuid4()),
                "type": "domain",
                "value": "demobank.com.pk",
                "attributes": {"scan_authorized": True},
                "criticality": 5,
            },
            {
                "id": str(uuid.uuid4()),
                "type": "domain",
                "value": "otherbank.com",
                "attributes": {},
                "criticality": 3,
            },
        ],
        config={"nuclei_allowlist": str(allow)},
    )
    events = [e async for e in SurfaceVulnScanCollector().run(ctx)]
    assert events == []
    assert called["urls"] == ["https://portal.demobank.com.pk"]
    assert "cves/" in called["templates"]
    assert "intrusive" in called["etags"]


async def test_empty_allowlist_refuses_scan(client, monkeypatch, tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing\n", encoding="utf-8")

    async def boom(*_a, **_k):
        raise AssertionError("run_nuclei must not be called")

    monkeypatch.setattr("koopa.modules.surface.collectors.run_nuclei", boom)

    ctx = CollectorContext(
        tenant_id=client.tenant_id,
        assets=[
            {
                "id": str(uuid.uuid4()),
                "type": "domain",
                "value": "demobank.com.pk",
                "attributes": {"scan_authorized": True},
            }
        ],
        config={"nuclei_allowlist": str(empty)},
    )
    with pytest.raises(NotConfigured, match="empty nuclei allowlist"):
        _ = [e async for e in SurfaceVulnScanCollector().run(ctx)]


def test_load_nuclei_templates_drops_banned_and_comments(tmp_path):
    path = tmp_path / "a.txt"
    path.write_text(
        "cves/\n# comment\ntoken-spray/\nintrusive-check/\nssl/\n",
        encoding="utf-8",
    )
    banned = excluded_tags("intrusive,dos,fuzzing,brute")
    # spray is not in banned list; "intrusive" substring drops intrusive-check
    got = load_nuclei_templates(path, banned | {"spray"})
    assert "cves/" in got
    assert "ssl/" in got
    assert "token-spray/" not in got
    assert "intrusive-check/" not in got
