"""triage.auto: verdict stored on the finding, malicious raises the score, no re-check spam."""

from koopa.collectors import CollectorContext
from koopa.core.models import Finding
from koopa.db import tenant_session
from koopa.modules.triage.collectors import AutoTriageCollector
from koopa.scheduler.service import tenant_assets_snapshot

ASSETS = [
    {"type": "domain", "value": "meezanbank.com", "criticality": 5},
    {"type": "brand", "value": "Meezan Bank", "attributes": {"aliases": ["Meezan"]}},
]


async def test_auto_triage_marks_and_rescores(client):
    for a in ASSETS:
        assert (await client.post("/v1/assets", json=a)).status_code == 201
    event = {
        "source": "test",
        "module": "brand",
        "category": "lookalike-domain",
        "observables": [{"type": "domain-name", "value": "meezan-bank-pay.top"}],
    }
    [res] = (await client.post("/v1/events?mode=sync", json=[event])).json()
    fid = res["finding_id"]
    before = (await client.get(f"/v1/findings/{fid}")).json()["risk_score"]

    seen = []

    async def fake_triage(value, **kw):
        seen.append((value, kw["official_domains"]))
        return {
            "verdict": "malicious",
            "score": 75,
            "factors": [
                {"signal": "safe_browsing_match", "weight": 40, "detail": "x"},
                {"signal": "virustotal_malicious", "weight": 35},
                {"signal": "hudsonrock_infostealer", "weight": 20},  # not reputation
            ],
            "sources_ok": ["google_safe_browsing"],
        }

    async with tenant_session(client.tenant_id) as s:
        assets = await tenant_assets_snapshot(s)
    ctx = CollectorContext(tenant_id=client.tenant_id, assets=assets, config={})
    col = AutoTriageCollector(triage=fake_triage)
    assert [e async for e in col.run(ctx)] == []
    assert seen == [("meezan-bank-pay.top", ["meezanbank.com"])]
    assert col.stats["raised"] == 1

    async with tenant_session(client.tenant_id) as s:
        f = await s.get(Finding, fid)
        assert f.evidence["triage"]["verdict"] == "malicious"
        assert f.evidence["triage"]["score"] == 75
        assert f.risk_score > before
        assert "reputation_malicious" in f.risk_factors["signals"]

    # Already checked within recheck_days: not looked up again.
    col2 = AutoTriageCollector(triage=fake_triage)
    _ = [e async for e in col2.run(ctx)]
    assert col2.stats["checked"] == 0


def test_reputation_verdict_ignores_typosquat_and_infostealer():
    from koopa.modules.triage.collectors import _public_platform, reputation_verdict

    own_site = [
        {"signal": "typosquat", "weight": 20},
        {"signal": "hudsonrock_infostealer", "weight": 20},
        {"signal": "leakix_events", "weight": 12},
    ]
    assert reputation_verdict(own_site) == ("clean", 0)
    assert reputation_verdict([{"signal": "virustotal_malicious", "weight": 35}]) == (
        "suspicious",
        35,
    )
    assert _public_platform("https://www.youtube.com/watch?v=x")
    assert not _public_platform("jazzcash-pay.top")
