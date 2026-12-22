"""Identity collectors: Hudson Rock fake, HIBP NotConfigured, GitHub fake."""

import uuid

import pytest

from koopa.collectors import CollectorContext, NotConfigured
from koopa.modules.identity.collectors import (
    HIBPCollector,
    HudsonRockCollector,
    SecretLeaksCollector,
    StealerImportCollector,
)
from koopa.verify.harness import FIXTURES_ROOT, _hbl_assets


def _ctx(config: dict | None = None, domains: list[str] | None = None) -> CollectorContext:
    assets = _hbl_assets("HBL", domains or ["hbl.com", "demobank.com.pk"])
    return CollectorContext(tenant_id=uuid.uuid4(), assets=assets, config=config or {})


async def test_hudsonrock_fake_emits_aggregate():
    col = HudsonRockCollector()
    events = [e async for e in col.run(_ctx({"fake": True, "min_total": 1}))]
    assert events
    assert all(e.category == "infostealer-infection" for e in events)
    assert "hudsonrock" in events[0].evidence
    assert "total_compromised" in events[0].evidence["hudsonrock"]
    # Aggregate only — no email/person fields in evidence
    assert "email" not in events[0].evidence["hudsonrock"]


async def test_hibp_always_not_configured():
    col = HIBPCollector()
    with pytest.raises(NotConfigured, match="hibp"):
        _ = [e async for e in col.run(_ctx())]


async def test_secret_leaks_fake():
    col = SecretLeaksCollector()
    events = [e async for e in col.run(_ctx({"fake": True, "limit": 3}))]
    assert events
    assert events[0].category == "secret-leak"


async def test_secret_leaks_needs_token():
    col = SecretLeaksCollector()
    with pytest.raises(NotConfigured, match="GITHUB"):
        _ = [e async for e in col.run(_ctx({}))]


async def test_stealer_import_fixture(client):
    """Collector imports fixture path when DB session available via tenant."""
    path = FIXTURES_ROOT / "identity.stealer-import" / "sample_stealer.txt"
    assert path.is_file()
    # Without matching assets in empty tenant, require_match=false still yields events
    # after store — use API path covered elsewhere; here just ensure path config required.
    col = StealerImportCollector()
    with pytest.raises(NotConfigured):
        _ = [e async for e in col.run(_ctx({}))]


@pytest.mark.parametrize(
    ("employees", "third_party", "category", "severity"),
    [
        (3, 3, "infostealer-infection", "high"),
        (0, 1, "infostealer-infection", "high"),
        (0, 0, "customer-infostealer-exposure", "low"),
    ],
)
async def test_hudsonrock_scores_staff_not_customers(
    monkeypatch, employees, third_party, category, severity
):
    from koopa.core.risk import engine
    from koopa.modules.identity import collectors
    from koopa.modules.identity.hudsonrock import DomainAggregate

    class Client:
        async def search_by_domain(self, domain):
            return DomainAggregate(
                domain=domain,
                total=employees + third_party + 12409,
                employees=employees,
                users=12409,
                third_party=third_party,
            )

    monkeypatch.setattr(collectors, "make_client", lambda config: Client())
    events = [e async for e in HudsonRockCollector().run(_ctx(domains=["hbl.com"]))]
    assert [e.category for e in events] == [category]
    risk = engine.score(events[0].category, events[0].signals, 5, 1.0, events[0].confidence)
    assert risk.severity.value == severity
