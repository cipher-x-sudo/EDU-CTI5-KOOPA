"""Threat-report ingestion, STIX bundles (parsed back with stix2) and STIX export."""

import pytest

from koopa.modules.analyst.api import get_report_fetcher
from koopa.modules.analyst.extract import extract
from koopa.modules.analyst.fetch import FakeReportFetcher, html_to_text
from koopa.modules.analyst.llm import FakeProvider
from koopa.modules.analyst.reports import ENRICH_SCHEMA, sanitize_enrichment
from koopa.modules.analyst.stix import (
    FINDING_EXT_ID,
    PROPERTY_EXT_ID,
    parse_bundle,
    report_bundle,
    sco_ext_id,
)
from tests.modules.test_analyst_api import seed, use_provider  # noqa: F401  (fixture)
from tests.modules.test_analyst_extract import REPORT

ENRICHMENT = {
    "summary": "FIN-PK runs fake e-banking portals against Pakistani banks.",
    "threat_actors": [
        {"name": "FIN-PK", "aliases": ["Wire Kite"], "justification": "Named in the report."}
    ],
    "malware": [{"name": "LummaC2", "justification": "Delivered as MeezanUpdate.apk."}],
    "ttps": [
        {
            "technique_id": "T1566.002",
            "name": "Spearphishing Link",
            "justification": "SMS lures link to fake login pages.",
        },
        {
            "technique_id": "T1111",
            "name": "Multi-Factor Authentication Interception",
            "justification": "The pages capture OTPs.",
        },
        {"technique_id": "not-a-technique", "name": "x", "justification": "dropped"},
    ],
}


def objects_by_type(bundle: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for o in bundle["objects"]:
        out.setdefault(o["type"], []).append(o)
    return out


# ---------------------------------------------------------------- STIX (pure)


def test_report_bundle_is_valid_stix():
    enrichment = sanitize_enrichment(ENRICHMENT)
    bundle = report_bundle(
        title="FIN-PK fake portals",
        extraction=extract(REPORT),
        enrichment=enrichment,
        source_url="https://intel.example.org/fin-pk",
    )
    parsed = parse_bundle(bundle)  # every object validates
    assert parsed.type == "bundle" and len(parsed.objects) == len(bundle["objects"])

    t = objects_by_type(bundle)
    [report] = t["report"]
    ids = {o["id"] for o in bundle["objects"]}
    assert set(report["object_refs"]) <= ids
    assert report["description"].startswith("FIN-PK runs")
    assert report["external_references"][0]["url"] == "https://intel.example.org/fin-pk"

    # indicators with patterns, each based on an observed object
    patterns = {i["pattern"] for i in t["indicator"]}
    assert "[domain-name:value = 'meezanbank-verify.top']" in patterns
    assert "[ipv4-addr:value = '91.215.85.17']" in patterns
    assert any(p.startswith("[file:hashes.'SHA-256' = ") for p in patterns)
    assert "[file:name = 'MeezanUpdate.apk']" in patterns
    rels = t["relationship"]
    based_on = {
        (r["source_ref"], r["target_ref"]) for r in rels if r["relationship_type"] == "based-on"
    }
    assert len(based_on) == len(t["indicator"])
    assert len(t["observed-data"][0]["object_refs"]) == len(t["indicator"])

    # attack patterns: from the text (4) plus one only the LLM mapped (T1111); invalid dropped
    aps = {a["external_references"][0]["external_id"]: a for a in t["attack-pattern"]}
    assert set(aps) == {"T1566.002", "T1056.003", "T1204.002", "T1190", "T1111"}
    assert aps["T1111"]["extensions"][PROPERTY_EXT_ID]["origin"] == "llm"
    assert aps["T1566.002"]["extensions"][PROPERTY_EXT_ID]["justification"].startswith("SMS")
    assert [v["name"] for v in t["vulnerability"]] == ["CVE-2024-3400"]

    [actor] = t["threat-actor"]
    [malware] = t["malware"]
    assert actor["aliases"] == ["Wire Kite"] and malware["is_family"] is True
    kinds = {
        (r["source_ref"].split("--")[0], r["relationship_type"], r["target_ref"].split("--")[0])
        for r in rels
    }
    assert ("threat-actor", "uses", "attack-pattern") in kinds
    assert ("threat-actor", "uses", "malware") in kinds
    assert ("malware", "exploits", "vulnerability") in kinds
    assert ("indicator", "indicates", "threat-actor") in kinds

    # KOOPA identity and the extension definitions are part of the bundle
    defs = {d["id"]: d for d in t["extension-definition"]}
    assert PROPERTY_EXT_ID in defs
    assert defs[PROPERTY_EXT_ID]["extension_types"] == ["property-extension"]
    assert t["identity"][0]["name"] == "KOOPA"


def test_custom_observables_use_extension_definitions():
    text = (
        "Pay to bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq or "
        "0x52908400098527886E0F7030069857D2E4169EE7"
    )
    bundle = report_bundle(title="Wallets", extraction=extract(text))
    parse_bundle(bundle)
    t = objects_by_type(bundle)
    wallets = t["x-koopa-cryptocurrency-wallet"]
    assert {w["currency"] for w in wallets} == {"BTC", "ETH"}
    ext = sco_ext_id("x-koopa-cryptocurrency-wallet")
    assert all(w["extensions"][ext] == {"extension_type": "new-sco"} for w in wallets)
    assert ext in {d["id"] for d in t["extension-definition"]}


def test_empty_report_and_pattern_escaping():
    bundle = report_bundle(title="Nothing here", extraction=extract("no indicators at all"))
    parse_bundle(bundle)
    [report] = objects_by_type(bundle)["report"]
    assert report["object_refs"]  # STIX requires at least one reference

    from koopa.core.models.enums import EntityType
    from koopa.modules.analyst.extract import Extraction, Ioc, IocType

    url = "https://evil.top/a'b\\c.exe"
    ioc = Ioc(IocType.URL, url, url, EntityType.URL)
    bundle = report_bundle(title="Quotes", extraction=Extraction([ioc]))
    parse_bundle(bundle)
    [ind] = objects_by_type(bundle)["indicator"]
    assert ind["pattern"] == "[url:value = 'https://evil.top/a\\'b\\\\c.exe']"


def test_sanitize_enrichment():
    out = sanitize_enrichment(
        {
            "summary": "s",
            "threat_actors": [{"name": " A  B ", "aliases": ["", "C"]}, {"name": "a b"}],
            "malware": [{"name": ""}],
            "ttps": [{"technique_id": "t1059.001"}, {"technique_id": "T99"}],
        }
    )
    assert out["threat_actors"] == [{"name": "A B", "aliases": ["C"], "justification": ""}]
    assert out["malware"] == []
    assert out["ttps"] == [{"technique_id": "T1059.001", "name": "PowerShell", "justification": ""}]
    assert sanitize_enrichment("garbage")["ttps"] == []
    assert ENRICH_SCHEMA["additionalProperties"] is False


# ---------------------------------------------------------------- API


async def test_report_enrich_submit_and_graph(client, use_provider):  # noqa: F811
    fake = use_provider(FakeProvider([FakeProvider.json(ENRICHMENT)]))
    r = await client.post(
        "/v1/analyst/reports",
        json={
            "text": REPORT,
            "title": "FIN-PK fake portals",
            "source_url": "https://intel.example.org/fin-pk",
            "submit": True,
            "mode": "sync",
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["llm"]["used"] is True and body["llm"]["model"] == "fake-model"
    assert body["enrichment"]["threat_actors"][0]["name"] == "FIN-PK"
    assert {t["value"] for t in body["ttps"]} >= {"T1566.002", "T1190"}
    parse_bundle(body["stix"])

    # the model got the report as data and the schema for structured output
    [req] = fake.requests
    assert req.output_schema == ENRICH_SCHEMA
    assert "<report>" in req.messages[0]["content"] and "T1190" in req.messages[0]["content"]

    sub = body["submission"]
    # file names have no core entity type yet: everything else is submitted
    assert sub["events"] == len(body["iocs"]) - 2 and sub["not_submitted"] == 2
    assert all(x["accepted"] for x in sub["results"])
    assert sub["findings"]

    f = (await client.get(f"/v1/findings/{sub['findings'][0]}")).json()
    assert f["module"] == "core" and f["category"] == "threat-report-ioc"
    assert f["evidence"]["report"]["title"] == "FIN-PK fake portals"
    types = {e["type"] for e in f["entities"]}
    assert {"threat-actor", "malware", "attack-pattern", "vulnerability"} <= types

    actors = (await client.get("/v1/entities?type=threat-actor")).json()["items"]
    assert [a["value"] for a in actors] == ["FIN-PK"]

    # co-occurring IOCs are linked: the report's IOCs form one cluster in the graph
    clusters = (await client.get("/v1/graph/clusters?min_size=3")).json()["clusters"]
    values = {e["value"] for e in clusters[0]["entities"]}
    assert {"meezanbank-verify.top", "hbl-online-support.xyz", "91.215.85.17"} <= values

    # replaying the same report deduplicates
    use_provider(FakeProvider([FakeProvider.json(ENRICHMENT)]))
    again = await client.post(
        "/v1/analyst/reports",
        json={"text": REPORT, "title": "FIN-PK fake portals", "submit": True, "mode": "sync"},
    )
    assert set(again.json()["submission"]["findings"]) == set(sub["findings"])
    assert all(not x["created"] for x in again.json()["submission"]["results"])


async def test_report_async_submission_queues_events(client, use_provider):  # noqa: F811
    from koopa.bus import get_redis
    from koopa.config import get_settings

    use_provider(None)
    r = await client.post(
        "/v1/analyst/reports",
        json={"text": "C2 evil-c2[.]top and 91.215.85.17", "submit": True},
    )
    body = r.json()
    assert body["submission"]["mode"] == "async" and len(body["submission"]["queued"]) == 2
    entries = await get_redis().xrange(
        get_settings().raw_stream, min=body["submission"]["queued"][0]
    )
    assert any("threat-report-ioc" in e[1]["event"] for e in entries)


async def test_report_limits_and_fetching(app, client, use_provider):  # noqa: F811
    use_provider(None, report_max_chars=1_000)
    r = await client.post("/v1/analyst/reports", json={"text": "x" * 1_001})
    assert r.status_code == 413
    r = await client.post("/v1/analyst/reports", json={"title": "no text"})
    assert r.status_code == 422
    r = await client.post(
        "/v1/analyst/reports", json={"source_url": "https://blog.example.org/r", "fetch": True}
    )
    assert r.status_code == 422 and "disabled" in r.json()["detail"]

    html = (
        "<html><head><title>APT report</title><script>var x='1.2.3.4'</script></head>"
        "<body><h1>Campaign</h1><p>C2 at <b>evil-c2[.]top</b></p><p>T1071.001</p></body></html>"
    )
    fetcher = FakeReportFetcher({"https://blog.example.org/r": ("text/html", html)})
    app.dependency_overrides[get_report_fetcher] = lambda: fetcher
    r = await client.post(
        "/v1/analyst/reports", json={"source_url": "https://blog.example.org/r", "fetch": True}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["title"] == "APT report" and body["fetched"]["content_type"] == "text/html"
    assert [i["value"] for i in body["iocs"]] == ["evil-c2.top"]
    assert [t["value"] for t in body["ttps"]] == ["T1071.001"]
    r = await client.post(
        "/v1/analyst/reports", json={"source_url": "https://blog.example.org/404", "fetch": True}
    )
    assert r.status_code == 422


def test_html_to_text():
    text, title = html_to_text("<title>T</title><style>.a{}</style><p>a <i>b</i></p><div>c</div>")
    assert title == "T" and text == "a b\nc"


# ---------------------------------------------------------------- STIX export


async def test_stix_export_findings_and_case(client, other_client):
    results = await seed(client, "meezanbank-secure.top", "meezan-verify.xyz")
    ids = [x["finding_id"] for x in results]
    r = await client.get(f"/v1/analyst/stix?finding_id={ids[0]}&finding_id={ids[1]}")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/stix+json")
    bundle = r.json()
    parse_bundle(bundle)
    t = objects_by_type(bundle)
    findings = t["x-koopa-finding"]
    assert {f["id"].split("--")[1] for f in findings} == set(ids)
    assert all(f["extensions"][FINDING_EXT_ID] == {"extension_type": "new-sdo"} for f in findings)
    assert findings[0]["severity"] == "critical" and findings[0]["module"] == "brand"
    obj_ids = {o["id"] for o in bundle["objects"]}
    for f in findings:
        assert len(f["object_refs"]) == 3 and set(f["object_refs"]) <= obj_ids
    # the shared IP appears once; relationships connect exported objects only
    assert len(t["ipv4-addr"]) == 1
    for rel in t["relationship"]:
        assert rel["source_ref"] in obj_ids and rel["target_ref"] in obj_ids
    hosted = [r for r in t["relationship"] if r["relationship_type"] == "x-koopa-hosted-on"]
    assert len(hosted) == 2
    meta = t["ipv4-addr"][0]["extensions"][PROPERTY_EXT_ID]
    assert meta["entity_id"] and meta["sightings"] == 2 and meta["sources"] == ["test"]

    case = (
        await client.post("/v1/cases", json={"title": "Phishing wave", "finding_ids": ids[:1]})
    ).json()
    bundle = (await client.get(f"/v1/analyst/stix?case_id={case['id']}")).json()
    parse_bundle(bundle)
    [grouping] = objects_by_type(bundle)["grouping"]
    assert grouping["name"] == "Phishing wave" and grouping["context"] == "suspicious-activity"
    assert f"x-koopa-finding--{ids[0]}" in grouping["object_refs"]
    assert len(objects_by_type(bundle)["x-koopa-finding"]) == 1

    # another tenant cannot export these findings or this case
    r = await other_client.get(f"/v1/analyst/stix?finding_id={ids[0]}")
    assert r.status_code == 404
    assert (await other_client.get(f"/v1/analyst/stix?case_id={case['id']}")).status_code == 404
    assert (await client.get("/v1/analyst/stix")).status_code == 422


async def test_stix_export_of_report_entities(client, use_provider):  # noqa: F811
    use_provider(FakeProvider([FakeProvider.json(ENRICHMENT)]))
    sub = (
        await client.post(
            "/v1/analyst/reports",
            json={"text": REPORT, "title": "FIN-PK", "submit": True, "mode": "sync"},
        )
    ).json()["submission"]
    query = "&".join(f"finding_id={f}" for f in sub["findings"])
    bundle = (await client.get(f"/v1/analyst/stix?{query}")).json()
    parse_bundle(bundle)
    t = objects_by_type(bundle)
    assert [a["name"] for a in t["threat-actor"]] == ["FIN-PK"]
    assert {a["external_references"][0]["external_id"] for a in t["attack-pattern"]} >= {"T1190"}
    assert t["vulnerability"][0]["external_references"][0]["external_id"] == "CVE-2024-3400"
    assert {"file", "url", "domain-name", "email-addr", "ipv6-addr"} <= set(t)


@pytest.mark.parametrize("value", ["not-a-hash"])
def test_unmappable_entities_are_skipped(value):
    from types import SimpleNamespace
    from uuid import uuid4

    from koopa.modules.analyst.stix import findings_bundle

    e = SimpleNamespace(
        id=uuid4(),
        type="file",
        value=value,
        attributes={},
        sightings=1,
        sources={},
        first_seen=None,
        last_seen=None,
    )
    bundle, skipped = findings_bundle(
        findings=[], entities=[e], relationships=[], finding_entities={}
    )
    assert skipped == [{"id": str(e.id), "type": "file", "value": value}]
    parse_bundle(bundle)
