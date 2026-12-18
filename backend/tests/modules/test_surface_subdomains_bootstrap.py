"""surface.subdomains always seeds apex/www when discovery sources fail."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest
from sqlalchemy import select

from koopa.collectors import CollectorContext, SourceFailed
from koopa.db import tenant_session
from koopa.modules.surface.collectors import SurfaceSubdomainsCollector
from koopa.modules.surface.crtsh import CrtshEntry
from koopa.modules.surface.models import SurfaceHost
from koopa.modules.surface.subdomains import bootstrap_hostnames


def test_bootstrap_hostnames_apex_and_www():
    assert bootstrap_hostnames(["sudo-fuzzers.com"]) == [
        "sudo-fuzzers.com",
        "www.sudo-fuzzers.com",
    ]


class _FailingCrtsh:
    """Mimics crt.sh after exhausted 502 retries."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.ok = False
        self.error = "crt.sh HTTP 502 for '%.sudo-fuzzers.com'"
        self.high_water_id = None
        self.rows_new = 0

    async def entries(self) -> AsyncIterator[CrtshEntry]:
        if False:  # pragma: no cover — empty async generator
            yield CrtshEntry(domains=[], fingerprint="")
        return


async def test_subdomains_bootstrap_when_crtsh_fails(client, monkeypatch):
    tenant_id = client.tenant_id
    roots = ["sudo-fuzzers.com"]
    created = await client.post(
        "/v1/assets",
        json={"type": "domain", "value": "sudo-fuzzers.com", "criticality": 5},
    )
    assert created.status_code == 201, created.text
    asset_id = created.json()["id"]
    bootstrap = {
        "sudo-fuzzers.com": ["104.21.1.1"],
        "www.sudo-fuzzers.com": ["104.21.1.1"],
    }

    async def fake_resolve(r: list[str]) -> dict[str, list[str]]:
        assert r == roots
        return bootstrap

    monkeypatch.setattr(
        "koopa.modules.surface.collectors.CrtshClient",
        _FailingCrtsh,
    )
    monkeypatch.setattr(
        "koopa.modules.surface.collectors.resolve_bootstrap_hosts",
        fake_resolve,
    )

    async def no_subfinder(*_a, **_k):
        raise FileNotFoundError("subfinder")

    monkeypatch.setattr(
        "koopa.modules.surface.collectors.run_subfinder",
        no_subfinder,
    )

    async def no_passive(*_a, **_k):
        return [], []

    monkeypatch.setattr(
        "koopa.modules.surface.passive_dns.gather_passive_subs",
        no_passive,
    )

    ctx = CollectorContext(
        tenant_id=tenant_id,
        assets=[
            {
                "id": asset_id,
                "type": "domain",
                "value": "sudo-fuzzers.com",
                "attributes": {"scan_authorized": True},
                "criticality": 5,
            }
        ],
        config={},
    )
    col = SurfaceSubdomainsCollector()
    events: list = []
    with pytest.raises(SourceFailed, match="crt.sh"):
        async for ev in col.run(ctx):
            events.append(ev)

    assert col.source_ok is False
    assert col.source_error and "502" in col.source_error
    assert any("crt.sh source failure" in n for n in col.notes)
    assert any("bootstrap hosts" in n for n in col.notes)

    async with tenant_session(tenant_id) as session:
        rows = (
            (await session.execute(select(SurfaceHost).where(SurfaceHost.tenant_id == tenant_id)))
            .scalars()
            .all()
        )
    fqdns = {h.fqdn for h in rows}
    assert "sudo-fuzzers.com" in fqdns
    assert "www.sudo-fuzzers.com" in fqdns
    apex = next(h for h in rows if h.fqdn == "sudo-fuzzers.com")
    assert "104.21.1.1" in (apex.addresses or [])
