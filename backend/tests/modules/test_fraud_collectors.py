"""Fraud collectors (offline: complaint files on disk, a fake Telegram source)."""

import csv
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from koopa.cli import create_tenant
from koopa.collectors import CollectorContext, registry
from koopa.collectors.runner import build_context
from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.processor import process_event
from koopa.db import tenant_session
from koopa.modules import discover
from koopa.modules.fraud.analysis import analyze, build_events
from koopa.modules.fraud.collectors import (
    ReportsFileCollector,
    TelegramCollector,
    matcher_from_snapshot,
)
from koopa.modules.fraud.sources import JsonlMessageSource, Message, StaticMessageSource

BRAND = {
    "id": str(uuid.uuid4()),
    "type": "brand",
    "value": "JazzCash",
    "attributes": {"aliases": ["Jazz Cash"]},
    "criticality": 4,
}


async def collect(collector, ctx):
    return [ev async for ev in collector.run(ctx)]


def test_collectors_are_registered():
    discover()
    reg = registry()
    assert reg["fraud.reports-file"].module == Module.FRAUD
    assert reg["fraud.telegram"].module == Module.FRAUD


def test_build_events_shapes():
    a = analyze(
        "JazzCash account band ho jayega, OTP batayen. JazzCash 0300-1234567 pe fee bhejein, "
        "details hxxps://jazzcash-verify[.]top",
        matcher_from_snapshot([BRAND]),
    )
    events = build_events(
        a,
        source="t",
        channel="sms",
        reported=True,
        report_counts={("phone", "+923001234567"): 3},
    )
    number, campaign = events
    assert number.category == "scam-number" and number.module == Module.FRAUD
    assert number.observables[0].type == EntityType.PHONE
    assert number.observables[0].value == "+923001234567"
    assert number.signals["reported_by_victims"] is True
    assert number.signals["report_count"] == 3 and number.evidence["report_count"] == 3
    assert number.asset_id == uuid.UUID(BRAND["id"])
    types = [o.type for o in number.observables]
    assert EntityType.URL in types and EntityType.USER_ACCOUNT in types
    wallet_idx = next(
        i for i, o in enumerate(number.observables) if o.value == "jazzcash:+923001234567"
    )
    assert any(
        r.source == wallet_idx and r.target == 0 and r.type == "x-koopa-wallet-of"
        for r in number.relations
    )
    assert campaign.category == "scam-campaign"
    assert campaign.observables[0].value == "https://jazzcash-verify.top/"
    assert "JazzCash" in campaign.title

    # more reports -> more confidence
    once = build_events(a, source="t", channel="sms", reported=True)[0]
    assert number.confidence > once.confidence


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


async def test_reports_file_csv_stores_and_is_idempotent(tmp_path):
    tenant = await create_tenant("F", f"ff-{uuid.uuid4().hex[:8]}")
    path = tmp_path / "complaints.csv"
    write_csv(
        path,
        [
            {
                "Complaint_ID": "C-1",
                "Caller": "0300-1112223",
                "Medium": "Voice",
                "Complaint": "Caller said BISP inaam nikla hai, CNIC 35202-1234567-1 manga",
                "Date": "01/11/2026 10:30",
            },
            {
                "Complaint_ID": "C-2",
                "Caller": "03001112223",
                "Medium": "SMS",
                "Complaint": "Mubarak ho Ehsaas program se 25000 ki raqam, fee bhejein",
                "Date": "02/11/2026",
            },
            {
                "Complaint_ID": "C-3",
                "Caller": "",
                "Medium": "WA",
                "Complaint": "Ghar baithe online job, daily profit, wa.me/923451234567",
                "Date": "",
            },
        ],
    )
    ctx = CollectorContext(tenant_id=tenant.id, config={"path": str(path)})
    events = await collect(ReportsFileCollector(), ctx)
    numbers = [e for e in events if e.category == "scam-number"]
    assert [e.observables[0].value for e in numbers] == [
        "+923001112223",
        "+923001112223",
        "+923451234567",
    ]
    assert [e.signals["report_count"] for e in numbers] == [1, 2, 1]
    assert all(e.module == Module.FRAUD and e.signals["reported_by_victims"] for e in numbers)
    assert all("1234567-1" not in e.description for e in events)

    from sqlalchemy import select

    from koopa.modules.fraud.models import FraudReport

    async with tenant_session(tenant.id) as s:
        rows = (await s.execute(select(FraudReport).order_by(FraudReport.reported_at))).scalars()
        rows = list(rows)
    assert len(rows) == 3
    assert {r.channel for r in rows} == {"call", "sms", "whatsapp"}
    assert {r.external_id for r in rows} == {"C-1", "C-2", "C-3"}
    assert rows[0].reported_at == datetime(2026, 11, 1, 10, 30, tzinfo=UTC)
    assert all(r.source == "fraud.reports-file" for r in rows)

    # importing the same file again stores nothing and emits nothing
    assert await collect(ReportsFileCollector(), ctx) == []

    # the events go through the pipeline into fraud findings
    async with tenant_session(tenant.id) as s:
        results = [await process_event(s, tenant.id, e) for e in numbers]
    assert results[0].finding_id == results[1].finding_id
    assert all(r.accepted for r in results)


async def test_reports_file_jsonl_without_store(tmp_path):
    path = tmp_path / "export.jsonl"
    lines = [
        {"text": "Lucky draw winner! call 0311-5556667", "channel": "sms"},
        {"text": "Same scam again 0311 5556667", "channel": "whatsapp"},
        {"text": ""},
    ]
    path.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    ctx = CollectorContext(
        tenant_id=uuid.uuid4(),
        assets=[BRAND],
        config={"path": str(path), "store": False, "fields": {"text": "text"}},
    )
    events = await collect(ReportsFileCollector(), ctx)
    assert [e.signals["report_count"] for e in events] == [1, 2]


async def test_reports_file_needs_path():
    from koopa.collectors import NotConfigured

    with pytest.raises(NotConfigured):
        await collect(ReportsFileCollector(), CollectorContext(tenant_id=uuid.uuid4()))


def telegram_messages():
    now = datetime.now(UTC)
    return [
        Message(
            "1",
            "pkjobs",
            "JazzCash ka lucky draw! Aap ne 50,000 jeete. Claim ke liye JazzCash 0301-2223334 "
            "pe 500 fee bhejein ya t.me/jazzcash_rewards",
            now - timedelta(hours=1),
            url="https://t.me/pkjobs/1",
        ),
        Message("2", "pkjobs", "Kal ka match kis ne dekha?", now - timedelta(hours=2)),
        Message("3", "pkjobs", "Lucky draw inaam, 0301-2223334", now - timedelta(days=3)),
        Message("4", "other", "BISP 8171 inaam 0333-9990001", now),
    ]


async def test_telegram_collector_with_fake_source():
    ctx = CollectorContext(
        tenant_id=uuid.uuid4(),
        assets=[BRAND],
        config={"chats": ["@pkjobs"], "since_hours": 24},
    )
    events = await collect(TelegramCollector(StaticMessageSource(telegram_messages())), ctx)
    assert {e.category for e in events} == {"scam-number", "scam-campaign"}
    number = next(e for e in events if e.category == "scam-number")
    assert number.observables[0].value == "+923012223334"
    assert number.signals["reported_by_victims"] is False
    assert "report_count" not in number.signals
    assert number.evidence["telegram"] == {
        "chat": "pkjobs",
        "message_id": "1",
        "url": "https://t.me/pkjobs/1",
    }
    assert number.require_match is True
    assert number.asset_id == uuid.UUID(BRAND["id"])
    campaign = next(e for e in events if e.category == "scam-campaign")
    assert campaign.observables[0].value == "@jazzcash_rewards"


async def test_telegram_victim_report_groups_count_reports(tmp_path):
    path = tmp_path / "tg.jsonl"
    now = datetime.now(UTC)
    rows = [
        {"id": i, "chat": "scamalertpk", "text": f"Is number se fraud call aya 0300 1231234 #{i}"}
        | {"date": (now - timedelta(minutes=i)).isoformat()}
        for i in range(3)
    ]
    path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    ctx = CollectorContext(
        tenant_id=uuid.uuid4(),
        config={
            "source": "jsonl",
            "path": str(path),
            "chats": ["scamalertpk"],
            "victim_reports": True,
            "require_match": False,
        },
    )
    collector = TelegramCollector()
    assert isinstance(collector.make_source(ctx.config), JsonlMessageSource)
    events = await collect(collector, ctx)
    assert [e.signals["report_count"] for e in events] == [1, 2, 3]
    assert all(e.signals["reported_by_victims"] for e in events)


def test_telethon_source_requires_credentials(monkeypatch):
    from koopa.modules.fraud.sources import TelethonSource

    monkeypatch.delenv("KOOPA_TELEGRAM_API_ID", raising=False)
    monkeypatch.delenv("KOOPA_TELEGRAM_API_HASH", raising=False)
    with pytest.raises(ValueError):
        TelethonSource()
    src = TelethonSource(api_id=1, api_hash="x", session="")
    assert src.api_id == 1


async def test_runner_snapshot_feeds_the_matcher(client):
    await client.post(
        "/v1/assets", json={"type": "brand", "value": "UBL", "attributes": {"aliases": ["UBL"]}}
    )
    ctx = await build_context(client.tenant_id, {"chats": ["x"]})
    ctx.config["since_hours"] = 1
    src = StaticMessageSource(
        [Message("9", "x", "UBL account block ho gaya, OTP batayen 0300 1212121")]
    )
    events = await collect(TelegramCollector(src), ctx)
    assert events and events[0].asset_id is not None
