"""Alert channels, matching, SSRF, encryption and delivery."""

from __future__ import annotations

import json
import uuid
from unittest.mock import MagicMock

import httpx
import pytest

from koopa.alerts.channels import build_message, deliver, pack_secrets, set_mail_sender
from koopa.alerts.crypto import decrypt_secret, encrypt_secret, mask_secret
from koopa.alerts.matching import FindingSnapshot, rule_matches, severity_at_least
from koopa.alerts.models import AlertChannel, AlertRule
from koopa.alerts.service import process_finding_change
from koopa.alerts.ssrf import UnsafeURL, validate_webhook_url
from koopa.config import get_settings
from koopa.core.models.enums import Role
from tests.test_api import ingest, phishing_event, setup_assets


@pytest.fixture(autouse=True)
def _secret_key(monkeypatch):
    monkeypatch.setenv("KOOPA_SECRET_KEY", "test-secret-key-for-alerts")
    monkeypatch.setenv("KOOPA_PUBLIC_URL", "http://localhost:8000")
    monkeypatch.setenv("KOOPA_ALERTS_ALLOW_HTTP", "true")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_crypto_roundtrip_and_mask():
    token = encrypt_secret("super-secret-url")
    assert decrypt_secret(token) == "super-secret-url"
    assert token != "super-secret-url"
    assert mask_secret("https://hooks.example/abc12345").endswith("2345")
    assert "*" in mask_secret("https://hooks.example/abc12345")


def test_ssrf_blocks_private_literals():
    with pytest.raises(UnsafeURL):
        validate_webhook_url("http://127.0.0.1/hook")
    with pytest.raises(UnsafeURL):
        validate_webhook_url("http://10.0.0.5/hook")
    with pytest.raises(UnsafeURL):
        validate_webhook_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(UnsafeURL):
        validate_webhook_url("ftp://example.com/x")


def test_ssrf_allows_public_literal_http_when_enabled():
    # 8.8.8.8 is public; ALERTS_ALLOW_HTTP is true in fixture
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
    snap_low = FindingSnapshot(
        id=snap.id,
        severity="low",
        module="brand",
        category="phishing-site",
        risk_score=10,
        title="x",
        status="new",
    )
    assert not rule_matches(rule, snap_low, "created")


def test_pack_secrets_webhook_requires_url():
    with pytest.raises(ValueError, match="webhook"):
        pack_secrets("webhook", {}, {})


async def test_api_channel_and_rule_crud(client):
    # Reject private webhook URL
    bad = await client.post(
        "/v1/alerts/channels",
        json={
            "type": "webhook",
            "name": "bad",
            "secrets": {"url": "http://127.0.0.1/hook"},
        },
    )
    assert bad.status_code == 422

    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)

    # Create channel pointing at a public literal IP (SSRF ok with allow_http)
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
    assert "*" in ch["secrets"]["url"]
    assert "http://8.8.8.8" not in json.dumps(ch)

    rule = await client.post(
        "/v1/alerts/rules",
        json={
            "name": "High+",
            "min_severity": "high",
            "channel_ids": [ch["id"]],
            "change_kinds": ["created", "escalated", "reopened"],
        },
    )
    assert rule.status_code == 201, rule.text
    assert (await client.get("/v1/alerts/rules")).json()

    # Seed assets + finding, then process change with mocked HTTP
    await setup_assets(client)
    [res] = await ingest(client, phishing_event("meezanbank-alerts.top"))
    assert res["change_kind"] == "created"

    async with httpx.AsyncClient(transport=transport) as http:
        rows = await process_finding_change(
            client.tenant_id, uuid.UUID(res["finding_id"]), "created", http_client=http
        )
    assert len(rows) == 1
    assert rows[0].status == "sent"
    assert len(captured) == 1
    body = json.loads(captured[0].content)
    assert body["kind"] == "created"
    assert "X-Koopa-Signature" in captured[0].headers

    # Idempotent: second process does not re-send
    async with httpx.AsyncClient(transport=transport) as http:
        again = await process_finding_change(
            client.tenant_id, uuid.UUID(res["finding_id"]), "created", http_client=http
        )
    assert again == []
    assert len(captured) == 1

    deliveries = (await client.get("/v1/alerts/deliveries")).json()
    assert deliveries["total"] >= 1
    assert deliveries["items"][0]["status"] == "sent"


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
