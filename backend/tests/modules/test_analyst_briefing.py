"""Briefing: deterministic digest and LLM narrative built only from it."""

import json
import uuid
from datetime import UTC, datetime, timedelta

from koopa.db import tenant_session
from koopa.modules.analyst.briefing import NARRATIVE_SYSTEM, digest
from koopa.modules.analyst.llm import FakeProvider, LLMRequest
from tests.modules.test_analyst_api import ASSETS, phishing, use_provider  # noqa: F401
from tests.modules.test_analyst_extract import REPORT


async def ingest(client, events):
    r = await client.post("/v1/events?mode=sync", json=events)
    assert r.status_code == 202, r.text
    return r.json()


async def populate(client):
    for a in ASSETS:
        assert (await client.post("/v1/assets", json=a)).status_code == 201
    old = (datetime.now(UTC) - timedelta(days=30)).isoformat()
    # an old finding that shows up again this week, and one that does not
    [recurring] = await ingest(client, [phishing("meezan-old.top", observed_at=old)])
    [stale] = await ingest(
        client, [phishing("meezan-stale.top", ip="203.0.113.50", observed_at=old)]
    )
    await ingest(client, [phishing("meezan-old.top")])
    # new this week: two phishing sites and a lookalike domain
    new = await ingest(
        client,
        [
            phishing("meezanbank-secure.top"),
            phishing("meezan-verify.xyz", ip="203.0.113.11"),
            {
                "source": "test",
                "module": "brand",
                "category": "lookalike-domain",
                "observables": [{"type": "domain-name", "value": "meezanbank.co"}],
            },
        ],
    )
    # a threat report links several IOCs into a new cluster
    r = await client.post(
        "/v1/analyst/reports",
        json={"text": REPORT, "title": "FIN-PK", "submit": True, "mode": "sync", "enrich": False},
    )
    assert r.status_code == 200, r.text
    case = await client.post(
        "/v1/cases", json={"title": "Phishing wave", "finding_ids": [new[0]["finding_id"]]}
    )
    assert case.status_code == 201
    return {"recurring": recurring, "stale": stale, "new": new, "case": case.json()}


async def test_digest(client, use_provider):  # noqa: F811
    use_provider(None)
    data = await populate(client)
    r = await client.post("/v1/analyst/briefing", json={"days": 7})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["narrative"] is None and body["llm_configured"] is False
    d = body["digest"]

    assert d["period"]["days"] == 7
    totals = d["totals"]
    assert totals["recurring_findings"] == 1
    assert totals["active_findings"] == totals["new_findings"] + 1
    assert totals["cases_opened"] == 1 and d["cases_opened"][0]["title"] == "Phishing wave"
    assert totals["new_clusters"] >= 1

    assert d["by_module"]["brand"] == 4 and d["by_module"]["core"] >= 5
    assert list(d["by_severity"]) == ["critical", "high", "medium", "low", "info"]
    assert sum(d["by_severity"].values()) == totals["active_findings"]
    assert sum(d["new_by_severity"].values()) == totals["new_findings"]

    top = d["top_risks"]
    assert [f["risk_score"] for f in top] == sorted((f["risk_score"] for f in top), reverse=True)
    stale_id = data["stale"]["finding_id"]
    assert stale_id not in {f["id"] for f in top}  # not seen in the period
    kinds = {(n["kind"], n["finding_id"]) for n in d["notable_changes"]}
    assert ("still-active", data["recurring"]["finding_id"]) in kinds
    assert ("new-critical", data["new"][0]["finding_id"]) in kinds

    cluster = d["new_clusters"][0]
    values = {e["value"] for e in cluster["entities"]}
    assert "meezanbank-verify.top" in values and cluster["finding_ids"]

    # 60 days include the stale finding
    d60 = (await client.post("/v1/analyst/briefing", json={"days": 60})).json()["digest"]
    assert d60["totals"]["active_findings"] == totals["active_findings"] + 1
    assert (await client.post("/v1/analyst/briefing", json={"days": 0})).status_code == 422


async def test_digest_is_deterministic_and_tenant_scoped(client, other_client):
    await populate(client)
    now = datetime.now(UTC)
    async with tenant_session(client.tenant_id) as s:
        a = await digest(s, 7, now=now)
    async with tenant_session(client.tenant_id) as s:
        b = await digest(s, 7, now=now)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    async with tenant_session(other_client.tenant_id) as s:
        empty = await digest(s, 7, now=now)
    assert empty["totals"]["active_findings"] == 0 and empty["top_risks"] == []
    assert empty["new_clusters"] == [] and empty["by_module"] == {}


async def test_narrative_uses_only_the_digest(client, use_provider):  # noqa: F811
    data = await populate(client)
    top_id = data["new"][0]["finding_id"]
    invented = str(uuid.uuid4())

    def write(req: LLMRequest):
        digest_text = req.messages[0]["content"]
        assert digest_text.startswith("<digest>") and top_id in digest_text
        return FakeProvider.text(
            f"Two new phishing sites target the bank [finding:{top_id}]. "
            f"Unrelated claim [finding:{invented}]."
        )

    fake = use_provider(FakeProvider([write]))
    body = (await client.post("/v1/analyst/briefing", json={"days": 7})).json()
    n = body["narrative"]
    assert n["text"].startswith("Two new phishing sites")
    assert n["citations"] == [top_id] and n["unverified_citations"] == [invented]
    [req] = fake.requests
    assert req.system == NARRATIVE_SYSTEM and not req.tools
    # the model sees the digest and nothing else
    assert (
        json.loads(req.messages[0]["content"][len("<digest>\n") : -len("\n</digest>")])
        == body["digest"]
    )

    # narrative=false skips the LLM
    use_provider(FakeProvider([]))
    body = (await client.post("/v1/analyst/briefing", json={"narrative": False})).json()
    assert body["narrative"] is None and body["llm_configured"] is True
