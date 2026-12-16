"""Takedown engine: contacts, templates, service, jobs, API, RLS."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage

import pytest
from sqlalchemy import select

from koopa.cli import create_api_key, create_tenant
from koopa.config import get_settings
from koopa.core.models import Asset, Finding
from koopa.core.models.enums import EntityType, FindingStatus, Module, Role, Severity
from koopa.core.pipeline.events import ObservableIn, RawEvent
from koopa.core.pipeline.processor import process_event
from koopa.db import admin_session, tenant_session
from koopa.takedowns.contacts import (
    StaticRdapClient,
    discover_contacts,
    parse_domain_rdap,
    parse_ip_rdap,
    platform_lookup,
)
from koopa.takedowns.jobs import (
    LivenessProbe,
    process_follow_ups,
    process_liveness,
    set_liveness_probe,
)
from koopa.takedowns.mail import RecordingMailSender, set_mail_sender
from koopa.takedowns.models import TakedownEvent, TakedownRequest
from koopa.takedowns.service import (
    TakedownError,
    approve,
    create_from_finding,
    submit,
)
from koopa.takedowns.templates import render_report


def _rdap_domain_fixture() -> dict:
    return {
        "ldhName": "phish.example",
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Example Registrar"],
                        ["email", {"type": "work"}, "text", "ops@registrar.example.invalid"],
                    ],
                ],
                "entities": [
                    {
                        "roles": ["abuse"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["fn", {}, "text", "Abuse"],
                                ["email", {}, "text", "abuse@registrar.example.invalid"],
                            ],
                        ],
                    }
                ],
            }
        ],
    }


def _rdap_ip_fixture() -> dict:
    return {
        "name": "TEST-NET-HOSTING",
        "handle": "NET-203",
        "entities": [
            {
                "roles": ["abuse"],
                "vcardArray": [
                    "vcard",
                    [
                        ["fn", {}, "text", "Hosting Abuse"],
                        ["email", {}, "text", "abuse@hosting.example.invalid"],
                    ],
                ],
            }
        ],
    }


def test_parse_domain_and_ip_rdap():
    dom = parse_domain_rdap(_rdap_domain_fixture())
    assert any("abuse@registrar" in c.abuse_contact for c in dom)
    assert dom[0].provider_kind == "registrar"
    ip = parse_ip_rdap(_rdap_ip_fixture())
    assert ip[0].abuse_contact == "abuse@hosting.example.invalid"
    assert ip[0].provider_kind == "hosting"


def test_platform_directory_and_ranking():
    hits = platform_lookup("https://facebook.com/fake-demo-bank")
    assert hits
    assert hits[0].contact_source == "platform-directory"
    assert hits[0].form_only is True


def test_template_render():
    subj, body = render_report(
        "phishing",
        reference="KOOPA-TD-TEST",
        target="evil.example",
        finding_title="Phish",
        first_seen="2026-01-01",
        last_seen="2026-01-02",
        asset_value="demobank.com.pk",
        risk_factors="live=True",
        evidence_summary="- url: https://evil.example",
        sender_name="Desk",
        sender_email="desk@example.invalid",
        tenant_name="Demo Bank",
    )
    assert "evil.example" in subj
    assert "KOOPA-TD-TEST" in body
    assert "Demo Bank" in body


async def _seed_finding(tenant_id: uuid.UUID) -> Finding:
    async with tenant_session(tenant_id) as session:
        session.add(
            Asset(
                tenant_id=tenant_id,
                type="domain",
                value="demobank.com.pk",
                criticality=5,
            )
        )
        await session.flush()
        ev = RawEvent(
            source="test",
            module=Module.BRAND,
            category="lookalike-domain",
            observables=[ObservableIn(type=EntityType.DOMAIN, value="demobank-secure.top")],
            title="Lookalike demobank-secure.top",
            signals={"dns_resolves": True},
            require_match=True,
        )
        await process_event(session, tenant_id, ev)
        finding = (
            await session.execute(
                select(Finding).where(Finding.category == "lookalike-domain").limit(1)
            )
        ).scalar_one()
        return finding


@pytest.fixture
async def td_tenant(app, monkeypatch):
    monkeypatch.setenv("KOOPA_TAKEDOWN_DRY_RUN", "true")
    get_settings.cache_clear()
    slug = f"td-{uuid.uuid4().hex[:8]}"
    tenant = await create_tenant("TD", slug)
    from koopa.core.models import Tenant

    async with admin_session() as s:
        t = await s.get(Tenant, tenant.id)
        assert t is not None
        t.settings = {"contact_name": "TD Desk", "contact_email": "td@example.invalid"}
    key = await create_api_key(slug, "test", Role.ADMIN)
    from httpx import ASGITransport, AsyncClient

    client = AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test", headers={"X-API-Key": key}
    )
    client.tenant_id = tenant.id  # type: ignore[attr-defined]
    yield client
    await client.aclose()
    get_settings.cache_clear()


async def test_create_approve_submit_dry_run(td_tenant):
    rec = RecordingMailSender()
    set_mail_sender(rec)
    finding = await _seed_finding(td_tenant.tenant_id)
    rdap = StaticRdapClient(
        domains={"demobank-secure.top": _rdap_domain_fixture()},
        ips={"203.0.113.10": _rdap_ip_fixture()},
    )

    async with tenant_session(td_tenant.tenant_id) as session:
        # Force finding match observable
        f = await session.get(Finding, finding.id)
        assert f is not None
        f.match = {
            **(f.match or {}),
            "observable": "demobank-secure.top",
            "asset_value": "demobank.com.pk",
        }
        await session.flush()
        req = await create_from_finding(
            session,
            td_tenant.tenant_id,
            f.id,
            "phishing",
            actor="analyst",
            rdap=rdap,
        )
        assert req.status == "draft"
        assert req.abuse_contact
        with pytest.raises(TakedownError, match="approval"):
            await submit(session, req)
        await approve(session, req, actor="analyst")
        await submit(session, req, actor="analyst", dry_run=True)
        assert req.status == "submitted"
        assert req.sla_due_at is not None
        events = (
            (
                await session.execute(
                    select(TakedownEvent).where(TakedownEvent.takedown_id == req.id)
                )
            )
            .scalars()
            .all()
        )
        assert {e.event_type for e in events} >= {"created", "approved", "submitted"}
    # dry-run should not call SMTP
    assert rec.sent == []


async def test_tenant_asset_guard(td_tenant):
    async with tenant_session(td_tenant.tenant_id) as session:
        orphan = Finding(
            tenant_id=td_tenant.tenant_id,
            module=Module.BRAND.value,
            category="lookalike-domain",
            title="Orphan",
            severity=Severity.HIGH.value,
            risk_score=80,
            confidence=0.9,
            status=FindingStatus.NEW.value,
            dedupe_key=f"orphan-{uuid.uuid4().hex}",
            asset_id=None,
            match={},
            evidence={},
            risk_factors={},
        )
        session.add(orphan)
        await session.flush()
        with pytest.raises(TakedownError, match="matched asset"):
            await create_from_finding(
                session, td_tenant.tenant_id, orphan.id, "phishing", actor="a"
            )


async def test_api_flow_and_cross_tenant_404(td_tenant, other_client):
    finding = await _seed_finding(td_tenant.tenant_id)
    async with tenant_session(td_tenant.tenant_id) as session:
        f = await session.get(Finding, finding.id)
        f.match = {**(f.match or {}), "observable": "evil.example.invalid"}
    # Manual contact so we don't need live RDAP
    r = await td_tenant.post(
        "/v1/takedowns",
        json={
            "finding_id": str(finding.id),
            "reason": "phishing",
            "send_mode": "email",
            "abuse_contact": "abuse@example.invalid",
            "provider_kind": "registrar",
            "provider_name": "Example",
            "contact_source": "manual",
        },
    )
    assert r.status_code == 201, r.text
    tid = r.json()["id"]
    assert (await td_tenant.post(f"/v1/takedowns/{tid}/approve")).status_code == 200
    sub = await td_tenant.post(f"/v1/takedowns/{tid}/submit")
    assert sub.status_code == 200, sub.text
    assert sub.json()["status"] == "submitted"
    detail = await td_tenant.get(f"/v1/takedowns/{tid}")
    assert detail.status_code == 200
    assert len(detail.json()["events"]) >= 3
    ev = await td_tenant.get(f"/v1/takedowns/{tid}/evidence?format=json")
    assert ev.status_code == 200
    assert ev.json()["reference"].startswith("KOOPA-TD-")
    # Cross-tenant 404
    assert (await other_client.get(f"/v1/takedowns/{tid}")).status_code == 404


async def test_follow_up_escalation_and_liveness(td_tenant, monkeypatch):
    monkeypatch.setenv("KOOPA_TAKEDOWN_MAX_FOLLOW_UPS", "2")
    monkeypatch.setenv("KOOPA_TAKEDOWN_DOWN_STREAK", "3")
    monkeypatch.setenv("KOOPA_TAKEDOWN_DOWN_SPAN_HOURS", "0")
    monkeypatch.setenv("KOOPA_TAKEDOWN_LIVENESS_MINUTES", "0")
    get_settings.cache_clear()
    set_mail_sender(RecordingMailSender())
    finding = await _seed_finding(td_tenant.tenant_id)
    target = "https://webhook-receiver:8080/phish"

    async with tenant_session(td_tenant.tenant_id) as session:
        f = await session.get(Finding, finding.id)
        f.match = {**(f.match or {}), "observable": target}
        req = await create_from_finding(
            session,
            td_tenant.tenant_id,
            f.id,
            "phishing",
            abuse_contact="abuse@example.invalid",
            provider_kind="registrar",
            provider_name="Reg",
            contact_source="manual",
            actor="a",
        )
        req.candidates = [
            {
                "provider_kind": "registrar",
                "provider_name": "Reg",
                "abuse_contact": "abuse@example.invalid",
                "contact_source": "manual",
                "rank": 0,
                "form_only": False,
            },
            {
                "provider_kind": "hosting",
                "provider_name": "Host",
                "abuse_contact": "host-abuse@example.invalid",
                "contact_source": "rdap",
                "rank": 1,
                "form_only": False,
            },
        ]
        await approve(session, req, actor="a")
        await submit(session, req, actor="a", dry_run=True)
        req.next_follow_up_at = datetime.now(UTC) - timedelta(minutes=1)
        n = await process_follow_ups(session, td_tenant.tenant_id)
        assert n["sent"] == 1
        assert req.follow_up_count == 1
        assert req.abuse_contact == "host-abuse@example.invalid"
        req_id = req.id
        # Make liveness due immediately
        req.next_check_at = datetime.now(UTC) - timedelta(seconds=1)

    probe = LivenessProbe({target: {"outcome": "down", "status": "http_404"}})
    set_liveness_probe(probe)
    try:
        for _ in range(3):
            async with tenant_session(td_tenant.tenant_id) as session:
                row = await session.get(TakedownRequest, req_id)
                row.next_check_at = datetime.now(UTC) - timedelta(seconds=1)
            live = await process_liveness(td_tenant.tenant_id)
        assert live["taken_down"] == 1
        async with tenant_session(td_tenant.tenant_id) as session:
            req = await session.get(TakedownRequest, req_id)
            assert req.status == "taken_down"
            assert req.last_check_status == "down"
            events = (
                (
                    await session.execute(
                        select(TakedownEvent).where(TakedownEvent.takedown_id == req_id)
                    )
                )
                .scalars()
                .all()
            )
            # No per-check "liveness" spam — only transitions + verified
            assert not any(e.event_type == "liveness" for e in events)
            assert any(e.event_type == "taken_down_verified" for e in events)
            f = await session.get(Finding, finding.id)
            assert f.status == FindingStatus.RESOLVED.value
            req.next_check_at = datetime.now(UTC) - timedelta(seconds=1)

        probe.results[target] = {"outcome": "up", "status": "http_200", "title_hash": "abc"}
        live = await process_liveness(td_tenant.tenant_id)
        assert live["reopened"] == 1
        async with tenant_session(td_tenant.tenant_id) as session:
            req = await session.get(TakedownRequest, req_id)
            assert req.status == "submitted"
    finally:
        set_liveness_probe(None)


async def test_rls_takedowns():
    a = await create_tenant("A", f"a-{uuid.uuid4().hex[:8]}")
    b = await create_tenant("B", f"b-{uuid.uuid4().hex[:8]}")
    async with tenant_session(a.id) as s:
        # minimal finding+asset via process
        s.add(Asset(tenant_id=a.id, type="domain", value="a.example", criticality=3))
        await s.flush()
    finding = await _seed_finding(a.id)
    async with tenant_session(a.id) as s:
        f = await s.get(Finding, finding.id)
        f.match = {**(f.match or {}), "observable": "phish.a.example"}
        req = await create_from_finding(
            s,
            a.id,
            f.id,
            "phishing",
            abuse_contact="abuse@example.invalid",
            provider_kind="other",
            provider_name="X",
            contact_source="manual",
        )
        rid = req.id
    async with tenant_session(b.id) as s:
        assert (await s.get(TakedownRequest, rid)) is None


async def test_discover_contacts_static_rdap(monkeypatch):
    rdap = StaticRdapClient(domains={"evil.example": _rdap_domain_fixture()})

    async def no_dns(host: str):
        return None

    monkeypatch.setattr("koopa.takedowns.contacts.resolve_ip", no_dns)
    result = await discover_contacts("evil.example", "domain", rdap=rdap, resolve_host=False)
    emails = [c.abuse_contact for c in result.candidates]
    assert "abuse@registrar.example.invalid" in emails


def test_mail_sender_records(monkeypatch):
    monkeypatch.setenv("KOOPA_TAKEDOWN_DRY_RUN", "false")
    monkeypatch.setenv("KOOPA_TAKEDOWN_SMTP_HOST", "localhost")
    get_settings.cache_clear()
    rec = RecordingMailSender()
    set_mail_sender(rec)
    from koopa.takedowns.mail import send_takedown_email

    try:
        send_takedown_email(
            to_addr="a@b.invalid",
            from_addr="c@d.invalid",
            subject="s",
            body="b",
            dry_run=False,
        )
        assert len(rec.sent) == 1
        assert isinstance(rec.sent[0], EmailMessage)
    finally:
        set_mail_sender(RecordingMailSender())
        get_settings.cache_clear()


async def test_redirect_to_private_ip_is_unknown(monkeypatch):
    monkeypatch.setenv("KOOPA_ALERTS_ALLOW_HTTP", "true")
    # Allow the initial hop without real DNS; redirect target must still be SSRF-checked.
    monkeypatch.setenv("KOOPA_ALERTS_DEV_ALLOW_HOSTS", "public.example")
    get_settings.cache_clear()
    import httpx

    from koopa.takedowns.liveness import guarded_get

    class RedirectGetter:
        def __init__(self) -> None:
            self.calls: list[str] = []

        async def get(self, url: str, *, headers: dict, timeout: float) -> httpx.Response:
            self.calls.append(url)
            req = httpx.Request("GET", url)
            if "public.example" in url:
                return httpx.Response(
                    302,
                    headers={"location": "http://169.254.169.254/latest/meta-data/"},
                    request=req,
                )
            return httpx.Response(200, text="should not reach", request=req)

    getter = RedirectGetter()
    result = await guarded_get("http://public.example/phish", getter=getter)
    assert result["outcome"] == "unknown"
    assert result["status"] == "ssrf_blocked"
    assert len(getter.calls) == 1  # refused before following into metadata IP
    get_settings.cache_clear()


async def test_unknown_does_not_increase_down_streak(td_tenant, monkeypatch):
    monkeypatch.setenv("KOOPA_TAKEDOWN_DOWN_STREAK", "3")
    monkeypatch.setenv("KOOPA_TAKEDOWN_DOWN_SPAN_HOURS", "0")
    get_settings.cache_clear()
    finding = await _seed_finding(td_tenant.tenant_id)
    target = "https://evil.example/x"

    async with tenant_session(td_tenant.tenant_id) as session:
        f = await session.get(Finding, finding.id)
        f.match = {**(f.match or {}), "observable": target}
        req = await create_from_finding(
            session,
            td_tenant.tenant_id,
            f.id,
            "phishing",
            abuse_contact="abuse@example.invalid",
            provider_kind="other",
            provider_name="X",
            contact_source="manual",
            actor="a",
        )
        await approve(session, req, actor="a")
        await submit(session, req, actor="a", dry_run=True)
        req.next_check_at = datetime.now(UTC) - timedelta(seconds=1)
        req_id = req.id

    probe = LivenessProbe({target: {"outcome": "unknown", "status": "timeout"}})
    set_liveness_probe(probe)
    try:
        for _ in range(5):
            async with tenant_session(td_tenant.tenant_id) as session:
                row = await session.get(TakedownRequest, req_id)
                row.next_check_at = datetime.now(UTC) - timedelta(seconds=1)
            await process_liveness(td_tenant.tenant_id)
        async with tenant_session(td_tenant.tenant_id) as session:
            req = await session.get(TakedownRequest, req_id)
            assert req.status == "submitted"
            assert req.down_streak == 0
            assert req.last_check_status == "unknown"
    finally:
        set_liveness_probe(None)


async def test_manual_follow_up_due_no_email(td_tenant, monkeypatch):
    monkeypatch.setenv("KOOPA_TAKEDOWN_MAX_FOLLOW_UPS", "2")
    get_settings.cache_clear()
    rec = RecordingMailSender()
    set_mail_sender(rec)
    finding = await _seed_finding(td_tenant.tenant_id)

    async with tenant_session(td_tenant.tenant_id) as session:
        f = await session.get(Finding, finding.id)
        f.match = {**(f.match or {}), "observable": "evil.example"}
        req = await create_from_finding(
            session,
            td_tenant.tenant_id,
            f.id,
            "phishing",
            send_mode="manual",
            abuse_contact="https://forms.example/report",
            provider_kind="platform",
            provider_name="Form",
            contact_source="platform-directory",
            actor="a",
        )
        assert req.send_mode == "manual"
        await approve(session, req, actor="a")
        await submit(session, req, actor="a", dry_run=True)
        req.next_follow_up_at = datetime.now(UTC) - timedelta(minutes=1)
        out = await process_follow_ups(session, td_tenant.tenant_id)
        assert out["due_events"] == 1
        assert out["sent"] == 0
        assert req.follow_up_count == 1
        events = (
            (
                await session.execute(
                    select(TakedownEvent).where(
                        TakedownEvent.takedown_id == req.id,
                        TakedownEvent.event_type == "follow_up_due",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(events) == 1
    assert rec.sent == []


async def test_failed_follow_up_does_not_increment(td_tenant, monkeypatch):
    monkeypatch.setenv("KOOPA_TAKEDOWN_DRY_RUN", "false")
    monkeypatch.setenv("KOOPA_TAKEDOWN_SMTP_HOST", "")  # force send failure when not dry-run
    monkeypatch.setenv("KOOPA_TAKEDOWN_MAX_FOLLOW_UPS", "2")
    get_settings.cache_clear()

    class Boom:
        def send(self, host, port, user, password, msg):
            raise RuntimeError("smtp down")

    set_mail_sender(Boom())  # type: ignore[arg-type]
    finding = await _seed_finding(td_tenant.tenant_id)

    async with tenant_session(td_tenant.tenant_id) as session:
        f = await session.get(Finding, finding.id)
        f.match = {**(f.match or {}), "observable": "evil.example"}
        req = await create_from_finding(
            session,
            td_tenant.tenant_id,
            f.id,
            "phishing",
            abuse_contact="abuse@example.invalid",
            provider_kind="registrar",
            provider_name="Reg",
            contact_source="manual",
            actor="a",
        )
        await approve(session, req, actor="a")
        # submit with dry_run override so create succeeds without SMTP
        await submit(session, req, actor="a", dry_run=True)
        before = req.follow_up_count
        req.next_follow_up_at = datetime.now(UTC) - timedelta(minutes=1)
        out = await process_follow_ups(session, td_tenant.tenant_id)
        assert out["sent"] == 0
        assert req.follow_up_count == before
        assert req.next_follow_up_at is not None
        assert req.next_follow_up_at > datetime.now(UTC)
        failed = (
            (
                await session.execute(
                    select(TakedownEvent).where(
                        TakedownEvent.takedown_id == req.id,
                        TakedownEvent.event_type == "follow_up_failed",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert failed
    set_mail_sender(RecordingMailSender())
    get_settings.cache_clear()


async def test_down_span_required(td_tenant, monkeypatch):
    monkeypatch.setenv("KOOPA_TAKEDOWN_DOWN_STREAK", "2")
    monkeypatch.setenv("KOOPA_TAKEDOWN_DOWN_SPAN_HOURS", "2")
    get_settings.cache_clear()
    finding = await _seed_finding(td_tenant.tenant_id)
    target = "https://gone.example/"

    async with tenant_session(td_tenant.tenant_id) as session:
        f = await session.get(Finding, finding.id)
        f.match = {**(f.match or {}), "observable": target}
        req = await create_from_finding(
            session,
            td_tenant.tenant_id,
            f.id,
            "phishing",
            abuse_contact="abuse@example.invalid",
            provider_kind="other",
            provider_name="X",
            contact_source="manual",
            actor="a",
        )
        await approve(session, req, actor="a")
        await submit(session, req, actor="a", dry_run=True)
        req_id = req.id

    probe = LivenessProbe({target: {"outcome": "down", "status": "http_404"}})
    set_liveness_probe(probe)
    try:
        for _ in range(3):
            async with tenant_session(td_tenant.tenant_id) as session:
                row = await session.get(TakedownRequest, req_id)
                row.next_check_at = datetime.now(UTC) - timedelta(seconds=1)
            live = await process_liveness(td_tenant.tenant_id)
        # Streak met but span not → still submitted
        assert live["taken_down"] == 0
        async with tenant_session(td_tenant.tenant_id) as session:
            req = await session.get(TakedownRequest, req_id)
            assert req.status == "submitted"
            assert req.down_streak >= 2
            assert req.first_down_at is not None
            # Backdate first_down_at so span is satisfied
            req.first_down_at = datetime.now(UTC) - timedelta(hours=3)
            req.next_check_at = datetime.now(UTC) - timedelta(seconds=1)
        live = await process_liveness(td_tenant.tenant_id)
        assert live["taken_down"] == 1
    finally:
        set_liveness_probe(None)


async def test_rdap_hold_is_down():
    from koopa.takedowns.liveness import check_rdap_hold

    class HoldRdap:
        async def domain_statuses(self, name: str) -> list[str]:
            return ["clientHold", "active"]

    result = await check_rdap_hold("evil.example", rdap=HoldRdap())
    assert result is not None
    assert result["outcome"] == "down"
    assert result["status"] == "rdap_hold"
