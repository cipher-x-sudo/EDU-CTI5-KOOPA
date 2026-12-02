"""Fraud API end to end: reports store, pipeline findings, aggregation, RLS (PostgreSQL + Redis)."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError

from koopa.cli import create_tenant
from koopa.core.models.enums import Role
from koopa.db import system_session, tenant_session
from koopa.modules.fraud.extract import iban_with_checksum
from koopa.modules.fraud.models import FraudReport

ASSETS = [
    {"type": "domain", "value": "meezanbank.com", "criticality": 5},
    {
        "type": "brand",
        "value": "Meezan Bank",
        "attributes": {"aliases": ["Meezan", "میزان بینک"]},
        "criticality": 5,
    },
    {"type": "phone_number", "value": "111-331-331", "criticality": 5},
]

SCAM = (
    "Assalam o alaikum, main Meezan Bank head office se bol raha hoon. Aap ka account block "
    "ho gaya hai. Apne mobile pe aya hua code batayen warna account band ho jayega. "
    "Mera CNIC 35202-1234567-1 aur card 4111 1111 1111 1111 hai."
)


async def setup_assets(client) -> dict[str, str]:
    ids = {}
    for a in ASSETS:
        r = await client.post("/v1/assets", json=a)
        assert r.status_code == 201, r.text
        ids[a["type"]] = r.json()["id"]
    return ids


async def submit(client, reports, mode="sync", status=201):
    r = await client.post(f"/v1/fraud/reports?mode={mode}", json=reports)
    assert r.status_code == status, r.text
    return r.json()


async def test_report_becomes_fraud_finding(client):
    ids = await setup_assets(client)
    iban = iban_with_checksum("PK", "HABB0012345678901234")
    body = await submit(
        client,
        [
            {
                "text": SCAM + f" Fee Easypaisa 0345-1234567 ya IBAN {iban} pe bhejein. "
                "Details: hxxps://meezan-kyc[.]top/verify",
                "channel": "call",
                "number": "0300-1234567",
                "reporter": "0321-5550000",
            }
        ],
    )
    assert body["mode"] == "sync" and body["stored"] == 1
    [res] = body["results"]
    assert res["scam_label"] in ("otp-theft", "account-block-kyc", "helpline-impersonation")
    assert res["numbers"][0] == "+923001234567"
    assert res["matched_asset_id"] == ids["brand"]
    categories = {f["category"] for f in res["findings"]}
    assert categories == {"scam-number", "scam-campaign"}
    assert all(f["accepted"] for f in res["findings"])

    page = (await client.get("/v1/findings?module=fraud")).json()
    assert page["total"] == 3  # two numbers + one campaign
    number_finding = next(f for f in page["items"] if "+923001234567" in f["title"])
    assert number_finding["module"] == "fraud"
    assert number_finding["category"] == "scam-number"
    assert number_finding["asset_id"] == ids["brand"]
    detail = (await client.get(f"/v1/findings/{number_finding['id']}")).json()
    assert detail["evidence"]["report_count"] == 1
    assert "1234567-1" not in str(detail)  # CNIC never stored
    types = {e["type"] for e in detail["entities"]}
    assert {"x-koopa-phone-number", "url", "user-account", "domain-name"} <= types
    accounts = {e["value"] for e in detail["entities"] if e["type"] == "user-account"}
    assert iban in accounts and "easypaisa:+923451234567" in accounts

    # stored report is redacted and the reporter is hashed
    [report] = (await client.get("/v1/fraud/reports")).json()["items"]
    assert "35202-*******-*" in report["raw_text"] and "1234567-1" not in report["raw_text"]
    assert "411111******1111" in report["raw_text"]
    assert report["reporter_hash"] and "5550000" not in report["reporter_hash"]
    assert report["entities"]["cnics"][0]["value"] == "35202-*******-*"
    assert report["channel"] == "call"


async def test_repeat_reports_raise_risk(client):
    await setup_assets(client)
    number = "0300-7778889"

    async def report(i: int) -> dict:
        body = await submit(
            client,
            [
                {
                    "text": f"Meezan Bank se call aya, OTP batayen warna account band. #{i}",
                    "number": number,
                    "reporter": f"victim-{i}",
                    "channel": "call",
                }
            ],
        )
        [f] = [f for f in body["results"][0]["findings"] if f["category"] == "scam-number"]
        return f

    first = await report(1)
    assert first["created"]
    scores = [first["risk_score"]]
    for i in range(2, 6):
        f = await report(i)
        assert f["finding_id"] == first["finding_id"] and not f["created"]
        scores.append(f["risk_score"])
    assert scores == sorted(scores) and scores[-1] > scores[0]

    finding = (await client.get(f"/v1/findings/{first['finding_id']}")).json()
    assert finding["occurrences"] == 5
    assert finding["evidence"]["report_count"] == 5
    assert finding["risk_score"] == scores[-1]

    numbers = (await client.get("/v1/fraud/numbers")).json()
    top = numbers["items"][0]
    assert top["number"] == "+923007778889" and top["reports"] == 5


async def test_duplicate_reports_are_not_counted_twice(client):
    await setup_assets(client)
    rep = {"text": "Lucky draw inaam, call 0311-2223334", "external_id": "CMP-1", "channel": "sms"}
    first = await submit(client, [rep])
    second = await submit(client, [rep, rep])
    assert first["stored"] == 1 and first["events"] == 1
    assert second["stored"] == 0 and second["duplicates"] == 2 and second["events"] == 0
    assert (await client.get("/v1/fraud/reports")).json()["total"] == 1


async def test_reports_without_brand_still_create_findings(client):
    body = await submit(
        client,
        [{"text": "Mubarak ho! BISP 8171 inaam 25000, fee bhejein 0333-1234567", "channel": "sms"}],
    )
    [res] = body["results"]
    assert res["scam_label"] == "govt-aid" and res["matched_asset_id"] is None
    assert res["findings"][0]["accepted"] and res["findings"][0]["finding_id"]


async def test_spoofed_official_number(client):
    ids = await setup_assets(client)
    body = await submit(
        client,
        [{"text": "Caller said he is from the bank fraud team", "number": "111-331-331"}],
    )
    [res] = body["results"]
    assert res["numbers"] == ["111331331"]
    assert res["matched_asset_id"] == ids["phone_number"]
    report = (await client.get("/v1/fraud/reports")).json()["items"][0]
    assert report["numbers"] == ["111331331"]
    [f] = res["findings"]
    finding = (await client.get(f"/v1/findings/{f['finding_id']}")).json()
    assert finding["title"].startswith("Spoofed official number 111331331")
    assert finding["evidence"]["spoofed_official_number"] is True


async def test_quoted_official_helpline_is_not_a_scam_number(client):
    await setup_assets(client)
    body = await submit(
        client,
        [
            {
                "text": "Meezan Bank ke naam pe call aya 0300-5554443 se, OTP manga. Asal helpline "
                "111-331-331 pe confirm kiya to pata chala fraud hai.",
                "channel": "call",
            }
        ],
    )
    [res] = body["results"]
    assert res["numbers"] == ["+923005554443"]
    primaries = {f["primary"] for f in res["findings"]}
    assert primaries == {"+923005554443"}
    ents = (await client.get("/v1/entities?type=x-koopa-phone-number")).json()["items"]
    assert {e["value"] for e in ents} == {"+923005554443"}


async def test_list_reports_filters(client):
    now = datetime.now(UTC)
    await submit(
        client,
        [
            {
                "text": "Your parcel is on hold, pay customs fee Rs 300 at tcs-help.xyz",
                "channel": "sms",
                "number": "+92 345 1112223",
                "reported_at": (now - timedelta(days=10)).isoformat(),
            },
            {
                "text": "Aap ka BISP inaam nikla hai 0300 1112223 pe call karein",
                "channel": "whatsapp",
                "reported_at": now.isoformat(),
            },
            {"text": "hello how are you", "channel": "sms"},
        ],
    )
    get = lambda q: client.get(f"/v1/fraud/reports{q}")  # noqa: E731
    assert (await get("")).json()["total"] == 3
    assert (await get("?label=delivery-parcel")).json()["total"] == 1
    assert (await get("?label=govt-aid")).json()["items"][0]["channel"] == "whatsapp"
    assert (await get("?channel=sms")).json()["total"] == 2
    assert (await get("?scam_only=true")).json()["total"] == 2
    assert (await get("?number=03451112223")).json()["total"] == 1
    assert (await get("?number=%2B923001112223")).json()["total"] == 1
    since = (now - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    assert (await get(f"?since={since}")).json()["total"] == 2
    assert (await get(f"?until={since}")).json()["total"] == 1
    assert (await get("?label=bogus")).status_code == 422
    rid = (await get("")).json()["items"][0]["id"]
    assert (await client.get(f"/v1/fraud/reports/{rid}")).status_code == 200
    assert (await client.get(f"/v1/fraud/reports/{uuid.uuid4()}")).status_code == 404


async def test_numbers_aggregation(client):
    ids = await setup_assets(client)
    reports = [
        {"text": f"Meezan account block, code batayen {n}", "number": n, "reporter": f"r{i}"}
        for i, n in enumerate(["03001110001"] * 4 + ["03001110002"] * 2 + ["03001110003"])
    ]
    reports.append({"text": "Lucky draw inaam jeeta, call 03001110002", "channel": "sms"})
    await submit(client, reports)
    page = (await client.get("/v1/fraud/numbers")).json()
    assert [(i["number"], i["reports"]) for i in page["items"]] == [
        ("+923001110001", 4),
        ("+923001110002", 3),
        ("+923001110003", 1),
    ]
    second = page["items"][1]
    assert set(second["labels"]) >= {"prize-lottery"}
    assert set(second["channels"]) == {"other", "sms"}
    assert page["items"][0]["impersonated_asset_ids"] == [ids["brand"]]
    assert page["items"][0]["first_seen"] <= page["items"][0]["last_seen"]
    assert (await client.get("/v1/fraud/numbers?min_reports=2")).json()["total"] == 2
    assert (await client.get("/v1/fraud/numbers?q=0003")).json()["total"] == 1
    assert (await client.get("/v1/fraud/numbers?label=prize-lottery")).json()["total"] == 1


async def test_analyze_does_not_store(client, make_client):
    await setup_assets(client)
    viewer = await make_client(Role.VIEWER, slug=client.slug)
    r = await viewer.post(
        "/v1/fraud/analyze",
        json={"text": "Meezan helpline 111-331-332 pe call karein, aap ka KYC update karna hai"},
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["classification"]["label"] == "account-block-kyc"
    assert out["entities"]["phones"][0]["value"] == "111331332"
    assert out["brand"]["asset_value"] in ("111-331-331", "Meezan Bank")
    assert (await client.get("/v1/fraud/reports")).json()["total"] == 0


async def test_rbac(client, make_client):
    viewer = await make_client(Role.VIEWER, slug=client.slug)
    rep = [{"text": "inaam nikla hai 0300 1234567"}]
    assert (await viewer.post("/v1/fraud/reports", json=rep)).status_code == 403
    assert (await viewer.get("/v1/fraud/reports")).status_code == 200
    assert (await viewer.get("/v1/fraud/numbers")).status_code == 200
    analyst = await make_client(Role.ANALYST, slug=client.slug)
    assert (await analyst.post("/v1/fraud/reports", json=rep)).status_code == 201
    assert (await client.post("/v1/fraud/reports", json=[{"text": ""}])).status_code == 422
    assert (
        await client.post("/v1/fraud/reports", json=[{"text": "x", "channel": "pigeon"}])
    ).status_code == 422


async def test_api_tenant_isolation(client, other_client):
    await submit(client, [{"text": "BISP inaam, call 0300 9998887", "channel": "sms"}])
    assert (await client.get("/v1/fraud/reports")).json()["total"] == 1
    assert (await other_client.get("/v1/fraud/reports")).json()["total"] == 0
    assert (await other_client.get("/v1/fraud/numbers")).json()["total"] == 0
    rid = (await client.get("/v1/fraud/reports")).json()["items"][0]["id"]
    assert (await other_client.get(f"/v1/fraud/reports/{rid}")).status_code == 404


async def test_rls_on_fraud_reports():
    a = await create_tenant("A", f"fa-{uuid.uuid4().hex[:8]}")
    b = await create_tenant("B", f"fb-{uuid.uuid4().hex[:8]}")

    def row(tenant_id):
        return FraudReport(
            tenant_id=tenant_id,
            channel="sms",
            source="test",
            fingerprint=uuid.uuid4().hex,
            raw_text="x",
            language="en",
            entities={},
            numbers=["+923001234567"],
            scam_score=0.9,
        )

    async with tenant_session(a.id) as s:
        s.add(row(a.id))
    async with tenant_session(a.id) as s:
        assert len((await s.execute(select(FraudReport))).scalars().all()) == 1
    async with tenant_session(b.id) as s:
        assert (await s.execute(select(FraudReport))).scalars().all() == []
    async with system_session() as s:
        assert (await s.execute(select(FraudReport))).scalars().all() == []
    with pytest.raises(DBAPIError):
        async with tenant_session(b.id) as s:
            s.add(row(a.id))


async def test_async_mode_goes_through_the_bus(client):
    from koopa.bus import get_redis
    from koopa.config import get_settings
    from koopa.worker import ensure_group, handle

    await setup_assets(client)
    body = await submit(
        client, [{"text": "Meezan KYC update karein warna account block, 0300 4445556"}], "async"
    )
    assert body["mode"] == "async" and body["queued"] == 1 and body["stored"] == 1

    redis = get_redis()
    s = get_settings()
    await ensure_group(redis)
    resp = await redis.xreadgroup(s.worker_group, "fraud-test", {s.raw_stream: ">"}, count=1000)
    mine = [f for _, f in resp[0][1] if f["tenant_id"] == str(client.tenant_id)]
    assert len(mine) == 1
    await handle(mine[0], redis)
    page = (await client.get("/v1/findings?module=fraud")).json()
    assert page["total"] == 1 and page["items"][0]["category"] == "scam-number"
