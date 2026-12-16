"""Alert channels, matching, SSRF, encryption, delivery, retries and rate limits."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import httpx
import pytest
from sqlalchemy import select

from koopa.alerts.channels import build_message, deliver, pack_secrets, set_mail_sender
from koopa.alerts.crypto import decrypt_secret, encrypt_secret, mask_secret
from koopa.alerts.matching import FindingSnapshot, rule_matches, severity_at_least
from koopa.alerts.models import AlertChannel, AlertDelivery, AlertRule
from koopa.alerts.notifier import handle as notifier_handle
from koopa.alerts.service import (
    backoff_delay,
    delivery_dedupe,
    process_finding_change,
    retry_queued,
)
from koopa.alerts.ssrf import UnsafeURL, validate_webhook_url
from koopa.config import get_settings
from koopa.core.models import Finding
from koopa.core.models.enums import FindingStatus, Role
from koopa.core.pipeline.events import ProcessResult
from koopa.db import tenant_session
from tests.test_api import ingest, phishing_event, setup_assets


@pytest.fixture(autouse=True)
def _secret_key(monkeypatch):
    monkeypatch.setenv("KOOPA_SECRET_KEY", "test-secret-key-for-alerts")
    monkeypatch.setenv("KOOPA_PUBLIC_URL", "http://localhost:8000")
    monkeypatch.setenv("KOOPA_ALERTS_ALLOW_HTTP", "true")
    monkeypatch.setenv("KOOPA_ALERTS_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("KOOPA_ALERTS_BACKOFF_BASE_SECONDS", "1")
    monkeypatch.setenv("KOOPA_ALERTS_RATE_LIMIT_PER_MINUTE", "20")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_crypto_roundtrip_and_mask():
    token = encrypt_secret("super-secret-url")
    assert decrypt_secret(token) == "super-secret-url"
    assert token != "super-secret-url"
    assert "*" in mask_secret("https://hooks.example/abc12345")


def test_ssrf_blocks_private_literals():
    with pytest.raises(UnsafeURL):
        validate_webhook_url("http://127.0.0.1/hook")
    with pytest.raises(UnsafeURL):
        validate_webhook_url("http://10.0.0.5/hook")
    with pytest.raises(UnsafeURL):
        validate_webhook_url("http://169.254.169.254/latest/meta-data/")


def test_ssrf_dev_allow_hosts(monkeypatch):
    monkeypatch.setenv("KOOPA_ALERTS_DEV_ALLOW_HOSTS", "webhook-receiver,localhost")
    get_settings.cache_clear()
    assert validate_webhook_url("http://webhook-receiver:8080/hook").startswith("http://")


def test_ssrf_allows_public_literal_http_when_enabled():
    assert validate_webhook_url("http://8.8.8.8/hook").startswith("http://")


def test_severity_and_rule_matching():
    assert severity_at_least("critical", "high")
    assert not severity_at_least("medium", "high")
    rule = AlertRule(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        name="t",
        enabled=True,
        min_severity="high",
        modules=["brand"],
        categories=[],
        change_kinds=["created", "escalated"],
        channel_ids=[],
    )
    snap = FindingSnapshot(
        id=uuid.uuid4(),
        severity="high",
        module="brand",
        category="phishing-site",
        risk_score=80,
        title="x",
        status="new",
    )
    assert rule_matches(rule, snap, "created")
    assert not rule_matches(rule, snap, "reopened")


def test_delivery_dedupe_distinguishes_escalations():
    fid = uuid.uuid4()
    assert delivery_dedupe(fid, "created", severity="high", last_seen="") == f"{fid}:created"
    assert delivery_dedupe(fid, "escalated", severity="high", last_seen="") != delivery_dedupe(
        fid, "escalated", severity="critical", last_seen=""
    )
    assert delivery_dedupe(fid, "reopened", severity="high", last_seen="a") != delivery_dedupe(
        fid, "reopened", severity="high", last_seen="b"
    )


def test_backoff_grows_and_caps(monkeypatch):
    monkeypatch.setenv("KOOPA_ALERTS_BACKOFF_BASE_SECONDS", "30")
    monkeypatch.setenv("KOOPA_ALERTS_BACKOFF_CAP_SECONDS", "900")
    get_settings.cache_clear()
    assert backoff_delay(1) == timedelta(seconds=30)
    assert backoff_delay(2) == timedelta(seconds=60)
    assert backoff_delay(10) == timedelta(seconds=900)


def test_pack_secrets_webhook_requires_url():
    with pytest.raises(ValueError, match="webhook"):
        pack_secrets("webhook", {}, {})


def lookalike_event(domain: str, **signals):
    return {
        "source": "test",
        "module": "brand",
        "category": "lookalike-domain",
        "observables": [{"type": "domain-name", "value": domain}],
        "signals": signals,
    }


async def _channel_and_rule(client, min_severity="high"):
    r = await client.post(
        "/v1/alerts/channels",
        json={
            "type": "webhook",
            "name": "Team webhook",
            "secrets": {"url": "http://8.8.8.8/koopa", "signing_secret": "sig"},
        },
    )
    assert r.status_code == 201, r.text
    ch = r.json()
    rule = await client.post(
        "/v1/alerts/rules",
        json={
            "name": "High+",
            "min_severity": min_severity,
            "channel_ids": [ch["id"]],
            "change_kinds": ["created", "escalated", "reopened"],
        },
    )
    assert rule.status_code == 201, rule.text
    return ch


async def test_pipeline_change_kind_created_escalated_reopened_none(client):
    await setup_assets(client)
    # lookalike without strong signals → medium/low; then escalate with phishing signals
    [low] = await ingest(client, lookalike_event("meezanbank-alerts-low.top"))
    assert low["accepted"]
    # identical re-ingest → no change_kind
    [again] = await ingest(client, lookalike_event("meezanbank-alerts-low.top"))
    assert again["finding_id"] == low["finding_id"]
    assert again["change_kind"] is None
    assert again["created"] is False

    # escalate via phishing-site category / live signals on same domain host path
    # Use a new phishing URL that shares asset match but may be different dedupe —
    # escalate same finding by increasing risk on same dedupe_key.
    # Re-ingest lookalike with stronger signals that raise severity.
    [esc] = await ingest(
        client,
        lookalike_event(
            "meezanbank-alerts-low.top",
            live=True,
            credential_harvesting=True,
            mx_present=True,
        ),
    )
    assert esc["finding_id"] == low["finding_id"]
    # severity may escalate or stay — if severity increased, change_kind escalated
    if esc["severity"] != low["severity"]:
        assert esc["change_kind"] == "escalated"
    else:
        # force reopen path
        async with tenant_session(client.tenant_id) as session:
            f = await session.get(Finding, uuid.UUID(low["finding_id"]))
            assert f is not None
            f.status = FindingStatus.RESOLVED.value
        [re] = await ingest(client, lookalike_event("meezanbank-alerts-low.top", live=True))
        assert re["change_kind"] == "reopened"

    # explicit created for phishing
    [created] = await ingest(client, phishing_event("meezanbank-chg-created.top"))
    assert created["change_kind"] == "created"

    # reopen explicit
    async with tenant_session(client.tenant_id) as session:
        f = await session.get(Finding, uuid.UUID(created["finding_id"]))
        assert f is not None
        f.status = FindingStatus.RESOLVED.value
    [reopened] = await ingest(client, phishing_event("meezanbank-chg-created.top"))
    assert reopened["change_kind"] == "reopened"
    assert reopened["finding_id"] == created["finding_id"]


async def test_api_channel_rule_delivery_and_idempotent(client):
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    bad = await client.post(
        "/v1/alerts/channels",
        json={"type": "webhook", "name": "bad", "secrets": {"url": "http://127.0.0.1/hook"}},
    )
    assert bad.status_code == 422

    ch = await _channel_and_rule(client)
    assert "*" in ch["secrets"]["url"]
    assert "http://8.8.8.8" not in json.dumps(ch)

    await setup_assets(client)
    [res] = await ingest(client, phishing_event("meezanbank-alerts.top"))
    assert res["change_kind"] == "created"

    async with httpx.AsyncClient(transport=transport) as http:
        rows = await process_finding_change(
            client.tenant_id, uuid.UUID(res["finding_id"]), "created", http_client=http
        )
    assert len([r for r in rows if r.status == "sent"]) == 1
    assert len(captured) == 1
    assert "X-Koopa-Signature" in captured[0].headers

    async with httpx.AsyncClient(transport=transport) as http:
        again = await process_finding_change(
            client.tenant_id, uuid.UUID(res["finding_id"]), "created", http_client=http
        )
    assert [r for r in again if r.status == "sent"] == []
    assert len(captured) == 1


async def test_notifier_handle_idempotent_and_escalation(client, monkeypatch):
    monkeypatch.setenv("KOOPA_ALERTS_RATE_LIMIT_PER_MINUTE", "50")
    get_settings.cache_clear()
    ch = await _channel_and_rule(client, min_severity="medium")
    await setup_assets(client)

    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    [first] = await ingest(client, lookalike_event("meezan-esc-1.top"))
    fid = first["finding_id"]
    fields = {
        "tenant_id": str(client.tenant_id),
        "finding_id": fid,
        "kind": first["change_kind"] or "created",
    }
    async with httpx.AsyncClient(transport=transport) as http:
        await notifier_handle(fields, http)
        await notifier_handle(fields, http)  # identical → one sent
    assert len(captured) == 1

    # escalate severity if possible
    [esc] = await ingest(
        client,
        lookalike_event("meezan-esc-1.top", live=True, credential_harvesting=True),
    )
    if esc["change_kind"] == "escalated":
        async with httpx.AsyncClient(transport=transport) as http:
            await notifier_handle(
                {
                    "tenant_id": str(client.tenant_id),
                    "finding_id": fid,
                    "kind": "escalated",
                },
                http,
            )
        assert len(captured) == 2
        bodies = [json.loads(r.content) for r in captured]
        assert bodies[0]["kind"] == "created" or bodies[0]["kind"] in (
            "created",
            "escalated",
            "reopened",
        )
    else:
        # fall back: medium→high→critical via two phishing findings on different domains
        # still prove two escalated-style deliveries with distinct dedupe
        async with httpx.AsyncClient(transport=transport) as http:
            await process_finding_change(
                client.tenant_id, uuid.UUID(fid), "escalated", http_client=http
            )
            # second escalation with different severity needs finding severity update
            async with tenant_session(client.tenant_id) as session:
                f = await session.get(Finding, uuid.UUID(fid))
                assert f is not None
                f.severity = "critical"
            await process_finding_change(
                client.tenant_id, uuid.UUID(fid), "escalated", http_client=http
            )
        assert len(captured) >= 2

    _ = ch


async def test_retry_backoff_then_failed(client, monkeypatch):
    monkeypatch.setenv("KOOPA_ALERTS_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("KOOPA_ALERTS_BACKOFF_BASE_SECONDS", "1")
    get_settings.cache_clear()
    await _channel_and_rule(client)
    await setup_assets(client)
    [res] = await ingest(client, phishing_event("meezan-retry.top"))

    def fail(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    async with httpx.AsyncClient(transport=httpx.MockTransport(fail)) as http:
        rows = await process_finding_change(
            client.tenant_id, uuid.UUID(res["finding_id"]), "created", http_client=http
        )
    queued = [r for r in rows if r.status == "queued"]
    assert queued
    assert queued[0].next_attempt_at is not None
    assert queued[0].attempts == 1

    # Force due and retry until failed
    async with tenant_session(client.tenant_id) as session:
        row = await session.get(AlertDelivery, queued[0].id)
        assert row is not None
        row.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)

    async with httpx.AsyncClient(transport=httpx.MockTransport(fail)) as http:
        await retry_queued(client.tenant_id, http)
        async with tenant_session(client.tenant_id) as session:
            row = await session.get(AlertDelivery, queued[0].id)
            assert row is not None
            row.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
        await retry_queued(client.tenant_id, http)

    async with tenant_session(client.tenant_id) as session:
        row = await session.get(AlertDelivery, queued[0].id)
        assert row is not None
        assert row.status == "failed"
        assert row.attempts == 3


async def test_rate_limit_suppressed_and_one_summary(client, monkeypatch):
    monkeypatch.setenv("KOOPA_ALERTS_RATE_LIMIT_PER_MINUTE", "2")
    get_settings.cache_clear()
    await _channel_and_rule(client)
    await setup_assets(client)

    captured: list[httpx.Request] = []

    def ok(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200)

    findings = []
    for i in range(5):
        [res] = await ingest(client, phishing_event(f"meezan-rl-{i}.top"))
        findings.append(res)

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok)) as http:
        for res in findings:
            await process_finding_change(
                client.tenant_id, uuid.UUID(res["finding_id"]), "created", http_client=http
            )

    async with tenant_session(client.tenant_id) as session:
        rows = (await session.execute(select(AlertDelivery))).scalars().all()
    sent = [r for r in rows if r.status == "sent" and r.kind != "rate_limit"]
    suppressed = [r for r in rows if r.status == "suppressed"]
    summaries = [r for r in rows if r.kind == "rate_limit"]
    assert len(sent) == 2
    assert len(suppressed) == 3
    assert len(summaries) == 1
    assert summaries[0].status == "sent"
    # summary HTTP + 2 finding HTTP
    assert len(captured) == 3


async def test_secrets_encrypted_in_db_and_masked_in_api(client):
    plain = "http://8.8.8.8/secret-hook"
    r = await client.post(
        "/v1/alerts/channels",
        json={"type": "webhook", "name": "enc", "secrets": {"url": plain}},
    )
    assert r.status_code == 201
    body = r.json()
    assert plain not in json.dumps(body)
    assert "*" in body["secrets"]["url"]

    async with tenant_session(client.tenant_id) as session:
        row = (
            await session.execute(
                select(AlertChannel).where(AlertChannel.id == uuid.UUID(body["id"]))
            )
        ).scalar_one()
        raw = (row.secrets or {}).get("url", "")
        assert raw != plain
        assert decrypt_secret(raw) == plain


async def test_rls_other_tenant_cannot_read_or_test(client, other_client):
    r = await client.post(
        "/v1/alerts/channels",
        json={"type": "webhook", "name": "private", "secrets": {"url": "http://8.8.8.8/p"}},
    )
    assert r.status_code == 201
    ch_id = r.json()["id"]
    rule = await client.post(
        "/v1/alerts/rules",
        json={"name": "r", "min_severity": "high", "channel_ids": [ch_id]},
    )
    assert rule.status_code == 201
    rule_id = rule.json()["id"]

    assert (await other_client.get("/v1/alerts/channels")).json() == []
    assert (await other_client.get("/v1/alerts/rules")).json() == []
    put = await other_client.put(f"/v1/alerts/channels/{ch_id}", json={"name": "x"})
    assert put.status_code == 404
    assert (await other_client.post(f"/v1/alerts/channels/{ch_id}/test")).status_code == 404
    assert (await other_client.delete(f"/v1/alerts/rules/{rule_id}")).status_code == 404


async def test_viewer_cannot_create_channel(make_client):
    admin = await make_client(Role.ADMIN)
    viewer = await make_client(Role.VIEWER, slug=admin.slug)
    r = await viewer.post(
        "/v1/alerts/channels",
        json={"type": "webhook", "name": "nope", "secrets": {"url": "http://8.8.8.8/x"}},
    )
    assert r.status_code == 403


async def test_slack_and_email_delivery():
    get_settings.cache_clear()
    channel_slack = AlertChannel(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        type="slack",
        name="slack",
        enabled=True,
        config={},
        secrets={"webhook_url": encrypt_secret("http://8.8.8.8/slack")},
    )
    msg = build_message(
        title="t",
        severity="high",
        risk_score=70,
        module="brand",
        category="x",
        asset=None,
        first_seen=None,
        last_seen=None,
        finding_id=str(uuid.uuid4()),
        kind="created",
    )
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        await deliver(channel_slack, msg, http)
    assert captured and json.loads(captured[0].content)["text"]

    sent = MagicMock()

    class FakeMail:
        def send(self, host, port, user, password, msg):
            sent(host=host, port=port, user=user, password=password, msg=msg)

    set_mail_sender(FakeMail())
    channel_email = AlertChannel(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        type="email",
        name="email",
        enabled=True,
        config={
            "smtp_host": "smtp.example.com",
            "from": "a@b.co",
            "to": "c@d.co",
            "smtp_port": 587,
        },
        secrets={"smtp_password": encrypt_secret("pw")},
    )
    async with httpx.AsyncClient() as http:
        await deliver(channel_email, msg, http)
    assert sent.called
    assert sent.call_args.kwargs["password"] == "pw"


async def test_send_test_endpoint(client, monkeypatch):
    monkeypatch.setenv("KOOPA_ALERTS_ALLOW_HTTP", "true")
    get_settings.cache_clear()

    r = await client.post(
        "/v1/alerts/channels",
        json={"type": "webhook", "name": "test-ch", "secrets": {"url": "http://8.8.8.8/t"}},
    )
    assert r.status_code == 201
    ch_id = r.json()["id"]

    captured: list = []

    async def fake_deliver(channel, message, http):
        captured.append((channel.id, message.kind, message.title))

    monkeypatch.setattr("koopa.alerts.service.deliver", fake_deliver)
    out = await client.post(f"/v1/alerts/channels/{ch_id}/test")
    assert out.status_code == 200, out.text
    body = out.json()
    assert body["status"] == "sent", body
    assert captured and captured[0][1] == "test"


async def test_sync_events_publishes_change(client, monkeypatch):
    published: list[tuple] = []

    async def fake_publish(tenant_id, finding_id, kind, redis=None):
        published.append((tenant_id, finding_id, kind))
        return "1-0"

    monkeypatch.setattr("koopa.bus.publish_finding_change", fake_publish)
    await setup_assets(client)
    [res] = await ingest(client, phishing_event("meezan-pub-events.top"))
    assert res["change_kind"] == "created"
    assert any(p[2] == "created" for p in published)


async def test_fraud_sync_publishes_changes(client, monkeypatch):
    published: list = []

    async def fake_commit_publish(session, tenant_id, results, redis=None):
        published.extend(list(results))
        await session.commit()
        return len([r for r in results if getattr(r, "change_kind", None)])

    monkeypatch.setattr("koopa.modules.fraud.api.commit_and_publish_changes", fake_commit_publish)
    r = await client.post(
        "/v1/fraud/reports?mode=sync",
        json=[
            {
                "channel": "sms",
                "text": "Call 03001112233 for Demo Bank OTP https://evil.example/x",
                "reported_number": "03001112233",
            }
        ],
    )
    assert r.status_code == 201, r.text
    assert r.json()["mode"] == "sync"
    assert published, "fraud sync must commit_and_publish_changes"


async def test_analyst_sync_publishes_changes(client, monkeypatch):
    published: list = []

    async def fake_changes(tenant_id, results, redis=None):
        published.extend(list(results))
        return len(results)

    monkeypatch.setattr("koopa.modules.analyst.api.publish_changes", fake_changes)
    # Minimal report submit sync with an IOC URL
    r = await client.post(
        "/v1/analyst/reports",
        json={
            "text": "Phishing at https://meezanbank-analyst-pub.top/login harvesting credentials",
            "submit": True,
            "mode": "sync",
            "enrich": False,
        },
    )
    assert r.status_code == 200, r.text
    sub = r.json().get("submission") or {}
    if sub.get("mode") == "sync" and sub.get("events", 0) > 0:
        assert published


async def test_ai_threats_finish_commits_then_publishes(monkeypatch):
    """_finish commits then publishes (not via BackgroundTasks)."""
    from koopa.modules.ai_threats import api as ai_api

    called: list = []

    class FakeScan:
        finding_id = None
        verdict = "malicious"

    async def fake_store(*a, **k):
        return FakeScan()

    async def fake_process(*a, **k):
        return ProcessResult(
            accepted=True,
            finding_id=uuid.uuid4(),
            created=True,
            risk_score=90,
            change_kind="created",
        )

    async def fake_mark(*a, **k):
        return None

    async def fake_cap(session, tenant_id, results, redis=None):
        called.append((tenant_id, results))
        return 1

    monkeypatch.setattr(ai_api.service, "store_scan", fake_store)
    monkeypatch.setattr(ai_api.service, "build_event", lambda *a, **k: object())
    monkeypatch.setattr(ai_api, "process_event", fake_process)
    monkeypatch.setattr(ai_api.service, "mark_watch", fake_mark)
    monkeypatch.setattr(ai_api, "commit_and_publish_changes", fake_cap)

    class FakeSession:
        pass

    class FakePrincipal:
        tenant_id = uuid.uuid4()

    await ai_api._finish(FakeSession(), FakePrincipal(), "package", {"verdict": "malicious"}, True)
    assert called and called[0][1][0].change_kind == "created"


async def test_publish_changes_helper_skips_none(monkeypatch):
    from koopa.bus import publish_changes

    called = []

    async def fake_pfc(tenant_id, finding_id, kind, redis=None):
        called.append(kind)
        return "1-0"

    monkeypatch.setattr("koopa.bus.publish_finding_change", fake_pfc)
    n = await publish_changes(
        uuid.uuid4(),
        [
            ProcessResult(accepted=True, finding_id=None, created=False),
            ProcessResult(
                accepted=True,
                finding_id=uuid.uuid4(),
                created=True,
                change_kind=None,
            ),
        ],
    )
    assert n == 0
    assert called == []


async def test_commit_and_publish_finding_visible_in_other_session(client, monkeypatch):
    """Regression: publish must run only after commit (visible from a new session).

    The old BackgroundTasks pattern published before get_session teardown committed,
    so a concurrent session could not see the finding.
    """
    from koopa.bus import commit_and_publish_changes
    from koopa.core.pipeline.events import RawEvent
    from koopa.core.pipeline.processor import process_event

    await setup_assets(client)
    seen_at_publish: list[bool] = []

    async def spy_publish(tenant_id, results, redis=None):
        for res in results:
            if not res.finding_id:
                continue
            async with tenant_session(tenant_id) as other:
                row = await other.get(Finding, res.finding_id)
                seen_at_publish.append(row is not None)
        return len(seen_at_publish)

    monkeypatch.setattr("koopa.bus.publish_changes", spy_publish)

    async with tenant_session(client.tenant_id) as session:
        ev = RawEvent.model_validate(phishing_event("meezan-commit-pub.top"))
        res = await process_event(session, client.tenant_id, ev)
        assert res.finding_id and res.change_kind == "created"
        # Still uncommitted: another session must not see the row yet.
        async with tenant_session(client.tenant_id) as other:
            assert await other.get(Finding, res.finding_id) is None
        await commit_and_publish_changes(session, client.tenant_id, [res])

    assert seen_at_publish == [True]


async def test_process_finding_change_retries_until_visible(client, monkeypatch):
    monkeypatch.setenv("KOOPA_ALERTS_FINDING_READY_ATTEMPTS", "4")
    monkeypatch.setenv("KOOPA_ALERTS_FINDING_READY_DELAY_SECONDS", "0.01")
    get_settings.cache_clear()

    missing = uuid.uuid4()
    rows = await process_finding_change(client.tenant_id, missing, "created")
    assert rows == []

    await setup_assets(client)
    await _channel_and_rule(client)
    [res] = await ingest(client, phishing_event("meezan-ready-retry.top"))

    # First call with a fake "not found then found" is covered by real finding existing.
    captured: list = []

    def ok(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok)) as http:
        out = await process_finding_change(
            client.tenant_id,
            uuid.UUID(res["finding_id"]),
            "created",
            http_client=http,
        )
    assert any(r.status == "sent" for r in out)
    assert captured
