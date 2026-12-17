"""Fill a demo tenant with realistic offline data for every dashboard page.

All content is fictional (Demo Bank / demobank.com.pk). Prefer real pipeline /
module service paths so risk scores, entities and graph edges stay consistent.

Seed calls ``process_event`` directly and intentionally does **not** publish
finding-change events (no alert deliveries during seed). Use the Alerts UI or
API against live ingest if you need to demo notifications.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert

from koopa.core.models import ApiKey, Asset, Case, Finding, Tenant
from koopa.core.models.enums import TLP, AssetType, CaseStatus, EntityType, Module, Role, Severity
from koopa.core.pipeline.events import ObservableIn, RawEvent, RelationIn
from koopa.core.pipeline.processor import load_matcher, process_event
from koopa.db import admin_session, tenant_session
from koopa.modules import discover
from koopa.modules.ai_threats.models import AIWatchItem
from koopa.modules.ai_threats.service import build_event, store_scan
from koopa.modules.detection import engine
from koopa.modules.detection.attack import get_catalog
from koopa.modules.detection.coverage import Declared
from koopa.modules.detection.models import DetectionRule
from koopa.modules.detection.service import upsert_coverage
from koopa.modules.detection.settings import DetectionSettings
from koopa.modules.fraud.models import Channel
from koopa.modules.fraud.service import ReportInput, ingest_reports
from koopa.scheduler.service import ensure_schedules
from koopa.security import generate_api_key

DEMO_DOMAIN = "demobank.com.pk"
DEMO_BRAND = "Demo Bank"
SOURCE = "seed-demo"
CAMPAIGN_IP = "198.51.100.42"  # TEST-NET-2 (documentation)


@dataclass
class SeedSummary:
    tenant_id: uuid.UUID
    slug: str
    name: str
    api_key: str
    counts: dict[str, int] = field(default_factory=dict)


def _ago(days: float, hours: float = 0) -> datetime:
    return datetime.now(UTC) - timedelta(days=days, hours=hours)


async def reset_demo_tenant(slug: str) -> None:
    if not slug.startswith("demo"):
        raise ValueError(
            f'refuse --reset for slug "{slug}": only slugs starting with "demo" may be reset'
        )
    async with admin_session() as s:
        tenant = (await s.execute(select(Tenant).where(Tenant.slug == slug))).scalar_one_or_none()
        if tenant is None:
            return
        print(f"deleting tenant slug={slug!r} id={tenant.id} (cascade)")
        await s.delete(tenant)


async def _ensure_tenant(name: str, slug: str) -> Tenant:
    async with admin_session() as s:
        tenant = (await s.execute(select(Tenant).where(Tenant.slug == slug))).scalar_one_or_none()
        if tenant is None:
            tenant = Tenant(name=name, slug=slug)
            s.add(tenant)
            await s.flush()
        elif tenant.name != name:
            tenant.name = name
        return tenant


async def _seed_assets(session, tenant_id: uuid.UUID) -> int:
    specs: list[dict[str, Any]] = [
        {
            "type": AssetType.DOMAIN.value,
            "value": DEMO_DOMAIN,
            "criticality": 5,
            "attributes": {},
        },
        {
            "type": AssetType.BRAND.value,
            "value": DEMO_BRAND,
            "criticality": 5,
            "attributes": {
                "aliases": ["DemoBank", "ڈیمو بینک", "Demo Bank Limited"],
            },
        },
        {
            "type": AssetType.PHONE_NUMBER.value,
            "value": "+92-21-111-336-626",
            "criticality": 4,
            "attributes": {"label": "official helpline"},
        },
        {
            "type": AssetType.MOBILE_APP.value,
            "value": "pk.com.demobank.app",
            "criticality": 4,
            "attributes": {"platform": "android"},
        },
        {
            "type": AssetType.KEYWORD.value,
            "value": "DemoBank Secure Login",
            "criticality": 3,
            "attributes": {},
        },
        {
            "type": AssetType.EMAIL_DOMAIN.value,
            "value": "demobank.com.pk",
            "criticality": 4,
            "attributes": {},
        },
        {
            "type": AssetType.PERSON.value,
            "value": "Ayesha Malik",
            "criticality": 5,
            "attributes": {"vip": True, "email": "ayesha.malik@demobank.com.pk", "title": "CISO"},
        },
        {
            "type": AssetType.PERSON.value,
            "value": "Bilal Khan",
            "criticality": 3,
            "attributes": {"email": "bkhan@demobank.com.pk", "title": "Analyst"},
        },
        {
            "type": AssetType.VENDOR.value,
            "value": "Demo Payments Ltd",
            "criticality": 4,
            "attributes": {"domains": ["demopayments.example.invalid"]},
        },
        {
            "type": AssetType.VENDOR.value,
            "value": "Demo Cloud Hosting",
            "criticality": 5,
            "attributes": {"domains": ["democloud.example.invalid"], "critical": True},
        },
        {
            "type": AssetType.VENDOR.value,
            "value": "Demo Card Services",
            "criticality": 3,
            "attributes": {"domains": ["democards.example.invalid"]},
        },
    ]
    n = 0
    for spec in specs:
        stmt = (
            insert(Asset)
            .values(tenant_id=tenant_id, **spec)
            .on_conflict_do_update(
                index_elements=[Asset.tenant_id, Asset.type, Asset.value],
                set_={
                    "attributes": spec["attributes"],
                    "criticality": spec["criticality"],
                },
            )
        )
        await session.execute(stmt)
        n += 1
    return n


def _phishing(
    domain: str,
    ip: str,
    *,
    observed_at: datetime,
    title: str | None = None,
) -> RawEvent:
    return RawEvent(
        source=SOURCE,
        module=Module.BRAND,
        category="phishing-site",
        observables=[
            ObservableIn(type=EntityType.URL, value=f"https://{domain}/login"),
            ObservableIn(type=EntityType.IPV4, value=ip),
        ],
        relations=[
            RelationIn(source=0, target=1, type="x-koopa-hosted-on", weight=0.9),
        ],
        title=title or f"Phishing site {domain}",
        signals={"live": True, "credential_harvesting": True, "has_login_form": True},
        evidence={"screenshot": f"seed://evidence/{domain}.png"},
        observed_at=observed_at,
        require_match=True,
    )


def _lookalike(domain: str, *, observed_at: datetime, ip: str | None = None) -> RawEvent:
    obs = [ObservableIn(type=EntityType.DOMAIN, value=domain)]
    rels: list[RelationIn] = []
    if ip:
        obs.append(ObservableIn(type=EntityType.IPV4, value=ip))
        rels.append(RelationIn(source=0, target=1, type="resolves-to", weight=0.8))
    return RawEvent(
        source=SOURCE,
        module=Module.BRAND,
        category="lookalike-domain",
        observables=obs,
        relations=rels,
        title=f"Lookalike {domain}",
        signals={"dns_resolves": bool(ip)},
        observed_at=observed_at,
        require_match=True,
    )


async def _seed_exposure(session, tenant_id: uuid.UUID) -> dict[str, int]:
    events = [
        _phishing("demobank-secure.top", CAMPAIGN_IP, observed_at=_ago(2)),
        _phishing("demobank-login.xyz", CAMPAIGN_IP, observed_at=_ago(3)),
        _phishing("demo-bank-verify.com", CAMPAIGN_IP, observed_at=_ago(5)),
        _lookalike("demobank.co", observed_at=_ago(7), ip="203.0.113.10"),
        _lookalike("dernobank.com.pk", observed_at=_ago(10), ip="203.0.113.11"),
        _lookalike("dem0bank.com.pk", observed_at=_ago(12)),
        _lookalike("demobank-pk.com", observed_at=_ago(18), ip="192.0.2.55"),
        _phishing("demobank-help.online", "203.0.113.77", observed_at=_ago(22)),
    ]
    created = 0
    findings = 0
    for ev in events:
        res = await process_event(session, tenant_id, ev)
        if res.accepted and res.created:
            created += 1
        if res.finding_id:
            findings += 1
    return {"exposure_events_created": created, "exposure_findings": findings}


def _fraud_complaints() -> list[ReportInput]:
    # Mix of English, Urdu, Roman Urdu; repeating numbers for "Top scam numbers".
    rows: list[tuple[str, str, str | None, float]] = [
        (
            "sms",
            "Demo Bank: your account will be blocked. Call 03001234567 immediately "
            "or visit https://demobank-secure.top/verify",
            "03001234567",
            1,
        ),
        (
            "whatsapp",
            "Assalam o Alaikum, DemoBank se bol raha hun. OTP share karein warna "
            "account band. Call 03001234567",
            "03001234567",
            2,
        ),
        (
            "sms",
            "ڈیمو بینک: آپ کا اکاؤنٹ معطل ہو رہا ہے۔ فوری طور پر 03001234567 پر کال کریں۔",
            "03001234567",
            3,
        ),
        (
            "call",
            "This is Demo Bank fraud team. Transfer PKR 50000 to IBAN "
            "PK36SCBL0000001123456702 to reverse a charge.",
            "02134567890",
            4,
        ),
        (
            "whatsapp",
            "DemoBank helpline: send JazzCash to 03009876543 for KYC update. "
            "Wallet 0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            "03009876543",
            5,
        ),
        (
            "sms",
            "Urgent: Demo Bank app pk.com.demobank.app update failed. Install from "
            "http://demobank-help.online/app.apk then call 03009876543",
            "03009876543",
            6,
        ),
        (
            "telegram",
            "Bhai DemoBank ka agent hun. Account verify karne ke liye CNIC photo "
            "bhejo. Number 03331234567",
            "03331234567",
            8,
        ),
        (
            "sms",
            "Your Demo Bank card is locked. Unlock at https://demo-bank-verify.com "
            "or dial 03331234567",
            "03331234567",
            9,
        ),
        (
            "whatsapp",
            "Demo Bank prize: claim Rs 1 lakh. Pay fee via IBAN PK12HABB0000001234567890 "
            "then WhatsApp 03451234567",
            "03451234567",
            11,
        ),
        (
            "sms",
            "ڈیمو بینک سیکیورٹی الرٹ: 03451234567 پر رابطہ کریں ورنہ اکاؤنٹ بند۔",
            "03451234567",
            12,
        ),
        (
            "facebook",
            "Official DemoBank support. Reset password here demobank-login.xyz Contact 03001112233",
            "03001112233",
            14,
        ),
        (
            "sms",
            "DemoBank: suspicious login from Karachi. Confirm with OTP to 03001112233",
            "03001112233",
            15,
        ),
        (
            "whatsapp",
            "Salam, main Demo Bank ka officer. Aap ka loan approve. Fee JazzCash "
            "03005556677 pe bhejein.",
            "03005556677",
            17,
        ),
        (
            "sms",
            "Final notice Demo Bank: update CNIC or account closes. Call 03005556677",
            "03005556677",
            20,
        ),
        (
            "web",
            "Customer complaint: received SMS claiming Demo Bank asked for EasyPaisa "
            "to 03111222333 and wallet bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            "03111222333",
            25,
        ),
    ]
    out: list[ReportInput] = []
    for i, (channel, text, number, days) in enumerate(rows):
        out.append(
            ReportInput(
                text=text,
                channel=channel if channel in {c.value for c in Channel} else Channel.OTHER.value,
                number=number,
                reporter=f"customer-{i + 1}",
                reported_at=_ago(days, hours=i),
                external_id=f"seed-fraud-{i + 1}",
            )
        )
    return out


async def _seed_fraud(session, tenant_id: uuid.UUID) -> dict[str, int]:
    matcher = await load_matcher(session)
    outcomes = await ingest_reports(
        session,
        tenant_id,
        _fraud_complaints(),
        source=SOURCE,
        matcher=matcher,
        require_match=False,
    )
    stored = sum(1 for o in outcomes if o.report_id and not o.duplicate)
    dupes = sum(1 for o in outcomes if o.duplicate)
    events = 0
    for o in outcomes:
        for ev in o.events:
            # Spread observation times from the complaint when present
            await process_event(session, tenant_id, ev)
            events += 1
    return {"fraud_reports": stored, "fraud_duplicates": dupes, "fraud_events": events}


async def _seed_cases(session, tenant_id: uuid.UUID) -> dict[str, int]:
    phishing = (
        (
            await session.execute(
                select(Finding).where(
                    Finding.module == Module.BRAND.value,
                    Finding.category.in_(("phishing-site", "lookalike-domain")),
                )
            )
        )
        .scalars()
        .all()
    )
    fraud = (
        (await session.execute(select(Finding).where(Finding.module == Module.FRAUD.value)))
        .scalars()
        .all()
    )

    async def upsert_case(title: str, severity: str, finding_ids: list[uuid.UUID]) -> uuid.UUID:
        existing = (
            await session.execute(select(Case).where(Case.title == title))
        ).scalar_one_or_none()
        if existing is None:
            case = Case(
                tenant_id=tenant_id,
                title=title,
                description=f"Seeded investigation: {title}",
                status=CaseStatus.OPEN.value,
                severity=severity,
                assignee="soc-analyst",
            )
            session.add(case)
            await session.flush()
            case_id = case.id
        else:
            case_id = existing.id
        if finding_ids:
            await session.execute(
                update(Finding).where(Finding.id.in_(finding_ids)).values(case_id=case_id)
            )
        return case_id

    phish_ids = [f.id for f in phishing if f.category == "phishing-site"][:5]
    fraud_ids = [f.id for f in fraud][:6]
    await upsert_case("Phishing wave — Demo Bank lookalikes", Severity.CRITICAL.value, phish_ids)
    await upsert_case("Fraud helpline spoofing campaign", Severity.HIGH.value, fraud_ids)
    return {"cases": 2, "case_findings": len(phish_ids) + len(fraud_ids)}


async def _seed_detection(session, tenant_id: uuid.UUID) -> dict[str, int]:
    case = (
        await session.execute(select(Case).where(Case.title.startswith("Phishing wave")).limit(1))
    ).scalar_one_or_none()
    if case is None:
        return {"detection_rules": 0, "coverage": 0}
    settings = DetectionSettings()
    catalog = get_catalog()
    result = await engine.build(
        session,
        engine.GenerationRequest(
            case_ids=[case.id],
            formats=["sigma", "yara", "kql", "spl"],
            store=True,
            origin=SOURCE,
            name="demo-phishing-wave",
        ),
        settings,
        catalog,
        tenant_id,
    )
    # Promote one stored rule to stable (idempotent)
    rule = (
        await session.execute(select(DetectionRule).where(DetectionRule.origin == SOURCE).limit(1))
    ).scalar_one_or_none()
    if rule is not None:
        rule.status = "stable"
    cov_n = await upsert_coverage(
        session,
        tenant_id,
        [
            Declared(
                technique_id="T1566.002",
                source="seed-siem",
                rule_name="Demo Bank phishing URL blocklist",
            ),
            Declared(
                technique_id="T1598.002",
                source="seed-siem",
                rule_name="Demo Bank spoofed SMS heuristic",
            ),
        ],
        replace_sources=None,
    )
    return {
        "detection_rules": sum(1 for r in result.rules if r.stored),
        "coverage": cov_n,
    }


async def _seed_darkweb(session, tenant_id: uuid.UUID) -> dict[str, int]:
    """Synthetic ransomware / vendor / chatter mentions (metadata only)."""
    from koopa.modules.darkweb.feed import VictimRecord
    from koopa.modules.darkweb.models import DarkwebMention
    from koopa.modules.darkweb.service import ingest_records

    matcher = await load_matcher(session)
    records = [
        VictimRecord(
            victim="Demo Payments Ltd",
            group="group-a",
            domain="demopayments.example.invalid",
            description="Synthetic vendor listing on a fictional leak site (demo only).",
            claim_url="https://example.invalid/leak/demopayments/",
            attackdate=_ago(3),
            discovered=_ago(3),
            source="ransomware.live",
        ),
        VictimRecord(
            victim="Demo Cloud Hosting",
            group="group-a",
            domain="democloud.example.invalid",
            description="Critical vendor listed by group-a (synthetic).",
            claim_url="https://example.invalid/leak/democloud/",
            attackdate=_ago(2),
            discovered=_ago(2),
            source="ransomware.live",
        ),
        # Alias-level brand mention → suspicious darkweb-chatter / data-leak
        VictimRecord(
            victim="DemoBank Limited notice",
            group="telegram-leak-watch",
            description="Chatter mentions DemoBank Limited credentials for sale (synthetic).",
            attackdate=_ago(1),
            discovered=_ago(1),
            source="telegram",
        ),
        # Near-miss that must be rejected
        VictimRecord(
            victim="DemoBanking Solutions",
            group="group-b",
            domain="demobanking.example.invalid",
            description="Near-miss name — must not match Demo Bank.",
            attackdate=_ago(4),
            discovered=_ago(4),
            source="ransomware.live",
        ),
    ]
    stats = await ingest_records(session, tenant_id, records, matcher, emit_events=True)
    findings = 0
    for ev in stats.events:
        res = await process_event(session, tenant_id, ev, matcher)
        if res.created:
            findings += 1
    existing = int(await session.scalar(select(func.count()).select_from(DarkwebMention)) or 0)
    print(
        "darkweb seed: "
        f"created={stats.created} rejected={stats.rejected} "
        f"near_misses={stats.rejected_near_misses}"
    )
    return {
        "darkweb_mentions": existing,
        "darkweb_created": stats.created,
        "darkweb_rejected": stats.rejected,
        "darkweb_findings": findings,
    }


async def _seed_surface(session, tenant_id: uuid.UUID) -> dict[str, int]:
    """Synthetic attack-surface hosts/exposures; authorise only the primary domain."""
    from koopa.modules.surface import service as surface_service
    from koopa.modules.surface.authz import ATTESTATION
    from koopa.modules.surface.email_security import FakeDns, audit_domain
    from koopa.modules.surface.models import SurfaceExposure, SurfaceHost
    from koopa.modules.surface.probe import ProbeResult
    from koopa.modules.surface.takeover import match_dangling_cname

    domain_asset = (
        await session.execute(
            select(Asset).where(
                Asset.tenant_id == tenant_id,
                Asset.type == AssetType.DOMAIN.value,
                Asset.value == DEMO_DOMAIN,
            )
        )
    ).scalar_one()
    attrs = dict(domain_asset.attributes or {})
    attrs.update(
        {
            "scan_authorized": True,
            "scan_authorized_at": datetime.now(UTC).isoformat(),
            "scan_authorized_by": "seed-demo",
            "scan_attestation": ATTESTATION,
        }
    )
    domain_asset.attributes = attrs

    roots = [DEMO_DOMAIN]
    asset_map = {DEMO_DOMAIN: domain_asset.id}
    subs = [
        "portal.demobank.com.pk",
        "vpn.demobank.com.pk",
        "mail.demobank.com.pk",
        "staging.demobank.com.pk",
        "legacy.demobank.com.pk",
    ]
    await surface_service.ingest_subdomains(
        session, tenant_id, subs, roots, asset_map, source="seed-demo"
    )

    portal_host, _ = await surface_service.upsert_host(
        session,
        tenant_id,
        "portal.demobank.com.pk",
        DEMO_DOMAIN,
        addresses=["203.0.113.20"],
        matched_asset_id=domain_asset.id,
        sources=["seed-demo"],
    )
    legacy_host, _ = await surface_service.upsert_host(
        session,
        tenant_id,
        "legacy.demobank.com.pk",
        DEMO_DOMAIN,
        addresses=["203.0.113.21"],
        matched_asset_id=domain_asset.id,
        sources=["seed-demo"],
    )
    takeover_host, _ = await surface_service.upsert_host(
        session,
        tenant_id,
        "pages.demobank.com.pk",
        DEMO_DOMAIN,
        addresses=["203.0.113.22"],
        cname_chain=["pages.github.io"],
        matched_asset_id=domain_asset.id,
        sources=["seed-demo"],
    )

    probe = ProbeResult(
        url="https://portal.demobank.com.pk/",
        host="portal.demobank.com.pk",
        status_code=200,
        title="Demo Bank Portal",
        server="nginx/1.18",
        tls={"not_after": "2024-01-01T00:00:00Z", "expired": True},
    )
    await surface_service.ingest_probe(session, tenant_id, portal_host, probe)

    expired_host, _ = await surface_service.upsert_host(
        session,
        tenant_id,
        "expired.demobank.com.pk",
        DEMO_DOMAIN,
        addresses=["203.0.113.23"],
        matched_asset_id=domain_asset.id,
    )
    await surface_service.store_exposure(
        session,
        tenant_id,
        category="certificate-issue",
        source="surface.tls-cert",
        title="Certificate issue: expired.demobank.com.pk",
        detail="expired",
        dedupe_key="cert:expired.demobank.com.pk",
        host_id=expired_host.id,
        signals={"expired_cert": True},
        matched_asset_id=domain_asset.id,
    )

    await surface_service.store_exposure(
        session,
        tenant_id,
        category="vulnerable-service",
        source="surface.vuln-scan",
        title="Known exploited CVE on legacy.demobank.com.pk",
        detail="CVE-2024-34001",
        dedupe_key="cve:legacy",
        host_id=legacy_host.id,
        cve_id="CVE-2024-34001",
        in_kev=True,
        epss=0.72,
        matched_asset_id=domain_asset.id,
    )

    dns = FakeDns(
        {
            DEMO_DOMAIN: ["v=spf1 -all"],
            f"_dmarc.{DEMO_DOMAIN}": ["v=DMARC1; p=none"],
        }
    )
    audit = audit_domain(DEMO_DOMAIN, dns)
    await surface_service.ingest_email_audit(session, tenant_id, audit, domain_asset.id)

    match = match_dangling_cname(
        "pages.github.io",
        "There isn't a GitHub Pages site here.",
    )
    if match:
        await surface_service.store_exposure(
            session,
            tenant_id,
            category="subdomain-takeover-candidate",
            source="surface.subdomains",
            title=f"Takeover candidate: {takeover_host.fqdn}",
            detail=match.provider,
            dedupe_key=f"takeover:{takeover_host.fqdn}",
            host_id=takeover_host.id,
            evidence={"cname": match.cname_target, "fingerprint": match.fingerprint},
            matched_asset_id=domain_asset.id,
        )

    hosts_n = int(await session.scalar(select(func.count()).select_from(SurfaceHost)) or 0)
    exps_n = int(await session.scalar(select(func.count()).select_from(SurfaceExposure)) or 0)
    print(f"surface seed: hosts={hosts_n} exposures={exps_n} authorized_domain={DEMO_DOMAIN}")
    return {
        "surface_hosts": hosts_n,
        "surface_exposures": exps_n,
        "surface_authorized": 1,
    }


async def _seed_identity(session, tenant_id: uuid.UUID) -> dict[str, int]:
    """Synthetic stealer / cookie / secret exposures (masked at rest)."""
    from koopa.modules.identity.models import IdentityExposure
    from koopa.modules.identity.service import ExposureDraft, build_event, store_exposure

    matcher = await load_matcher(session)
    drafts = [
        ExposureDraft(
            category="infostealer-infection",
            source=SOURCE,
            email="alice.khan@demobank.com.pk",
            password="DemoPass!2024",
            service_url="https://portal.demobank.com.pk/login",
            malware_family="RedLine",
            observed_at=_ago(2),
            evidence={"malware_family": "RedLine"},
            require_match=True,
        ),
        ExposureDraft(
            category="leaked-credential",
            source=SOURCE,
            username="bkhan",
            password="ReuseSame!99",
            service_url="https://vpn.demobank.com.pk/adfs/",
            observed_at=_ago(5),
            require_match=True,
        ),
        ExposureDraft(
            category="leaked-credential",
            source=SOURCE,
            email="carol@demobank.com.pk",
            password="ReuseSame!99",
            service_url="https://webmail.demobank.com.pk/",
            observed_at=_ago(4),
            require_match=True,
        ),
        ExposureDraft(
            category="session-cookie-exposure",
            source=SOURCE,
            email="ayesha.malik@demobank.com.pk",
            service_url="https://portal.demobank.com.pk/",
            cookies=[
                {
                    "name": "SESSION",
                    "domain": ".demobank.com.pk",
                    "expires_at": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
                }
            ],
            observed_at=_ago(1),
            require_match=True,
        ),
        ExposureDraft(
            category="secret-leak",
            source=SOURCE,
            service_url="https://github.com/example/corp-config/blob/main/config.yaml",
            observed_at=_ago(3),
            evidence={
                "github": {"repository": "example/corp-config", "pattern": "generic_api_key"}
            },
            require_match=False,
        ),
        ExposureDraft(
            category="breach-exposure",
            source=SOURCE,
            email="legacy@demobank.com.pk",
            password="OldBreach1",
            service_url="https://old.demobank.com.pk/",
            observed_at=_ago(400),
            require_match=True,
        ),
    ]
    created = 0
    findings = 0
    for draft in drafts:
        row, status = await store_exposure(session, tenant_id, draft, matcher)
        if status != "created" or row is None:
            continue
        created += 1
        result = await process_event(session, tenant_id, build_event(row), matcher)
        if result.finding_id:
            row.finding_id = result.finding_id
        if result.created:
            findings += 1
    # Hudson Rock-style aggregate finding (no per-person rows).
    agg = RawEvent(
        source=SOURCE,
        module=Module.IDENTITY,
        category="infostealer-infection",
        observables=[ObservableIn(type=EntityType.DOMAIN, value=DEMO_DOMAIN)],
        title=f"Infostealer exposure aggregate: {DEMO_DOMAIN}",
        description="Demo aggregate counts only (Hudson Rock style)",
        evidence={
            "hudsonrock": {
                "domain": DEMO_DOMAIN,
                "total_compromised": 12,
                "employees": 4,
                "third_party": 8,
                "stealer_families": ["RedLine", "Raccoon"],
            }
        },
        signals={"recent_infection": True},
        confidence=0.75,
        observed_at=_ago(1),
        require_match=True,
    )
    r = await process_event(session, tenant_id, agg, matcher)
    if r.created:
        findings += 1
    existing = int(await session.scalar(select(func.count()).select_from(IdentityExposure)) or 0)
    return {
        "identity_exposures": existing,
        "identity_seed_created": created,
        "identity_findings": findings,
    }


async def _seed_ai_threats(session, tenant_id: uuid.UUID) -> dict[str, int]:
    watches = [
        ("pypi", "openai", "Official OpenAI Python SDK"),
        ("npm", "@anthropic-ai/sdk", "Official Anthropic JS SDK"),
        ("huggingface", "bert-base-uncased", "Baseline encoder model"),
    ]
    for eco, name, notes in watches:
        stmt = (
            insert(AIWatchItem)
            .values(tenant_id=tenant_id, ecosystem=eco, name=name, notes=notes)
            .on_conflict_do_nothing(constraint="uq_ai_watch_items_name")
        )
        await session.execute(stmt)

    malicious_pkg = {
        "type": "package",
        "ecosystem": "pypi",
        "target": "opneai",
        "version": "0.0.7",
        "verdict": "malicious",
        "risk": 92,
        "url": "https://pypi.org/project/opneai/",
        "reasons": ["typosquat of openai", "install hook downloads payload"],
        "typosquat_of": [{"target": "openai", "distance": 1}],
        "signals": {"typosquat": True, "install_hook": True},
        "iocs": {"urls": ["https://203.0.113.200/payload"], "ips": ["203.0.113.200"]},
        "code": {
            "install_hooks": ["setup.py:os.system"],
            "findings": [
                {
                    "rule": "subprocess-shell",
                    "severity": "high",
                    "file": "setup.py",
                    "line": 40,
                }
            ],
        },
    }
    malicious_model = {
        "type": "model",
        "ecosystem": "huggingface",
        "target": "demo-bank/customer-intent-v2",
        "revision": "abc123",
        "verdict": "malicious",
        "risk": 88,
        "url": "https://huggingface.co/demo-bank/customer-intent-v2",
        "reasons": ["pickle with dangerous globals", "model card prompt injection"],
        "signals": {"pickle_exec": True, "card_injection": True},
        "files": [
            {
                "filename": "pytorch_model.bin",
                "format": "pickle",
                "verdict": "malicious",
                "globals": [
                    {"module": "os", "name": "system", "risk": "dangerous"},
                    {"module": "subprocess", "name": "Popen", "risk": "dangerous"},
                ],
            }
        ],
        "iocs": {"urls": ["https://192.0.2.99/exfil"]},
    }
    clean_pkg = {
        "type": "package",
        "ecosystem": "pypi",
        "target": "openai",
        "version": "1.40.0",
        "verdict": "clean",
        "risk": 5,
        "url": "https://pypi.org/project/openai/",
        "reasons": ["matches watched package", "no dangerous install hooks"],
        "signals": {},
    }

    scans = 0
    findings = 0
    for report, ttype in (
        (malicious_pkg, "package"),
        (malicious_model, "model"),
        (clean_pkg, "package"),
    ):
        # Skip if an identical target+verdict scan already exists
        from koopa.modules.ai_threats.models import AIScan

        exists = (
            await session.execute(
                select(AIScan.id).where(
                    AIScan.target == report["target"],
                    AIScan.verdict == report["verdict"],
                    AIScan.origin == SOURCE,
                )
            )
        ).scalar_one_or_none()
        if exists:
            continue
        scan = await store_scan(session, tenant_id, ttype, report, origin=SOURCE)
        scans += 1
        ev = build_event(report, source=SOURCE, require_match=False)
        if ev is not None:
            # Backdate created_at-ish via observed_at
            ev.observed_at = _ago(4 if ttype == "package" else 6)
            res = await process_event(session, tenant_id, ev)
            if res.finding_id:
                scan.finding_id = res.finding_id
                findings += 1
    return {"ai_watchlist": len(watches), "ai_scans": scans, "ai_findings": findings}


async def _seed_collectors(session, tenant_id: uuid.UUID) -> dict[str, int]:
    from koopa.core.models import CollectorRun

    rows = await ensure_schedules(session, tenant_id)
    # Fake past runs for a couple of collectors so the Collectors page is lively
    targets = ["exposure.typosquat", "ai_threats.package-watch"]
    added = 0
    for name in targets:
        row = next((r for r in rows if r.collector_name == name), None)
        if row is None:
            continue
        existing = await session.scalar(
            select(func.count())
            .select_from(CollectorRun)
            .where(CollectorRun.collector_name == name, CollectorRun.trigger == "scheduled")
        )
        if existing and existing > 0:
            continue
        finished = _ago(1, hours=2)
        session.add(
            CollectorRun(
                tenant_id=tenant_id,
                collector_name=name,
                trigger="scheduled",
                status="ok",
                event_count=3 if "exposure" in name else 1,
                started_at=finished - timedelta(seconds=12),
                finished_at=finished,
            )
        )
        row.last_run_at = finished
        row.last_status = "ok"
        row.last_event_count = 3 if "exposure" in name else 1
        row.last_error = None
        added += 1
    return {"collector_schedules": len(rows), "collector_runs": added}


async def _mint_api_key(tenant_id: uuid.UUID) -> str:
    key, prefix, digest = generate_api_key()
    async with admin_session() as s:
        # Drop previous seed-demo keys so re-runs do not pile up useless rows
        await s.execute(
            delete(ApiKey).where(ApiKey.tenant_id == tenant_id, ApiKey.name == "seed-demo")
        )
        s.add(
            ApiKey(
                tenant_id=tenant_id,
                name="seed-demo",
                prefix=prefix,
                key_hash=digest,
                role=Role.ADMIN.value,
            )
        )
    return key


async def _seed_alerts(session, tenant_id: uuid.UUID) -> None:
    """Example webhook channel + high/critical rule (disabled channel so seed stays offline)."""
    from koopa.alerts.crypto import encrypt_secret
    from koopa.alerts.models import AlertChannel, AlertRule

    existing = await session.scalar(
        select(AlertChannel).where(AlertChannel.name == "Demo webhook").limit(1)
    )
    if existing is None:
        channel = AlertChannel(
            tenant_id=tenant_id,
            type="webhook",
            name="Demo webhook",
            enabled=False,
            config={},
            # Skip live SSRF resolve at seed time; delivery still validates the URL.
            secrets={"url": encrypt_secret("https://example.com/koopa-demo-webhook")},
        )
        session.add(channel)
        await session.flush()
    else:
        channel = existing

    rule = await session.scalar(
        select(AlertRule).where(AlertRule.name == "High and critical").limit(1)
    )
    if rule is None:
        session.add(
            AlertRule(
                tenant_id=tenant_id,
                name="High and critical",
                enabled=True,
                min_severity=Severity.HIGH.value,
                modules=[],
                categories=[],
                change_kinds=["created", "escalated", "reopened", "takedown_overdue"],
                channel_ids=[channel.id],
            )
        )
        await session.flush()


async def _seed_takedowns(session, tenant_id: uuid.UUID) -> int:
    """Three example takedowns: draft, submitted+overdue, taken_down (example.invalid contacts)."""
    from koopa.takedowns.models import TakedownEvent, TakedownRequest
    from koopa.takedowns.service import new_reference
    from koopa.takedowns.templates import render_report

    existing = int(await session.scalar(select(func.count()).select_from(TakedownRequest)) or 0)
    if existing:
        return existing

    findings = (
        (
            await session.execute(
                select(Finding)
                .where(Finding.category.in_(("phishing-site", "lookalike-domain")))
                .where(Finding.asset_id.is_not(None))
                .order_by(Finding.risk_score.desc())
                .limit(5)
            )
        )
        .scalars()
        .all()
    )
    if len(findings) < 3:
        return 0

    sender = ("Demo Bank Abuse Desk", "abuse@demobank.example.invalid")
    specs = [
        ("draft", findings[0], "phishing", None, None),
        ("submitted", findings[1], "phishing", _ago(10), _ago(3)),  # overdue (SLA 7d)
        ("taken_down", findings[2], "trademark", _ago(20), None),
    ]
    for status, finding, reason, submitted_at, sla_due in specs:
        m = finding.match or {}
        target = str(m.get("observable") or finding.title)
        ref = new_reference()
        subject, body = render_report(
            reason,
            reference=ref,
            target=target,
            finding_title=finding.title,
            first_seen=finding.first_seen.isoformat() if finding.first_seen else "",
            last_seen=finding.last_seen.isoformat() if finding.last_seen else "",
            asset_value=str(m.get("asset_value") or DEMO_DOMAIN),
            risk_factors="seed-demo",
            evidence_summary="- seed://evidence/demo",
            sender_name=sender[0],
            sender_email=sender[1],
            tenant_name=DEMO_BRAND,
        )
        req = TakedownRequest(
            tenant_id=tenant_id,
            finding_id=finding.id,
            case_id=finding.case_id,
            reference=ref,
            target=target,
            target_type="domain" if "." in target and "://" not in target else "url",
            reason=reason,
            provider_kind="registrar",
            provider_name="Example Registrar",
            abuse_contact="abuse@example.invalid",
            contact_source="manual",
            send_mode="email",
            status=status,
            report_subject=subject,
            report_body=body,
            candidates=[
                {
                    "provider_kind": "registrar",
                    "provider_name": "Example Registrar",
                    "abuse_contact": "abuse@example.invalid",
                    "contact_source": "manual",
                    "rank": 0,
                    "notes": "seed-demo",
                    "form_only": False,
                }
            ],
            evidence={"urls": [], "domains": [target], "notes": "seed-demo"},
            submitted_at=submitted_at,
            sla_due_at=sla_due
            if sla_due
            else (
                submitted_at + timedelta(days=7) if submitted_at and status == "submitted" else None
            ),
            follow_up_count=1 if status == "submitted" else 0,
            next_follow_up_at=None,
            resolved_at=_ago(5) if status == "taken_down" else None,
            created_by="seed-demo",
            approved_by="seed-demo" if status != "draft" else None,
        )
        if status == "submitted" and req.sla_due_at is None:
            req.sla_due_at = _ago(3)
        session.add(req)
        await session.flush()
        session.add(
            TakedownEvent(
                tenant_id=tenant_id,
                takedown_id=req.id,
                event_type="created",
                actor="seed-demo",
                details={"seed": True},
            )
        )
        if status != "draft":
            session.add(
                TakedownEvent(
                    tenant_id=tenant_id,
                    takedown_id=req.id,
                    event_type="submitted",
                    actor="seed-demo",
                    details={"status": "dry_run", "seed": True},
                )
            )
        if status == "taken_down":
            session.add(
                TakedownEvent(
                    tenant_id=tenant_id,
                    takedown_id=req.id,
                    event_type="taken_down_verified",
                    actor="seed-demo",
                    details={"seed": True},
                )
            )
    await session.flush()
    return 3


async def _counts(session) -> dict[str, int]:
    from koopa.alerts.models import AlertChannel, AlertDelivery, AlertRule
    from koopa.core.models import CollectorRun, CollectorSchedule, Entity
    from koopa.modules.ai_threats.models import AIScan, AIWatchItem
    from koopa.modules.darkweb.models import DarkwebMention
    from koopa.modules.detection.models import DetectionCoverage, DetectionRule
    from koopa.modules.fraud.models import FraudReport
    from koopa.modules.identity.models import IdentityAuditEvent, IdentityExposure
    from koopa.modules.surface.models import SurfaceExposure, SurfaceHost
    from koopa.takedowns.models import TakedownRequest

    async def n(model) -> int:
        return int(await session.scalar(select(func.count()).select_from(model)) or 0)

    return {
        "assets": await n(Asset),
        "findings": await n(Finding),
        "entities": await n(Entity),
        "cases": await n(Case),
        "fraud_reports": await n(FraudReport),
        "identity_exposures": await n(IdentityExposure),
        "identity_audit_events": await n(IdentityAuditEvent),
        "darkweb_mentions": await n(DarkwebMention),
        "surface_hosts": await n(SurfaceHost),
        "surface_exposures": await n(SurfaceExposure),
        "detection_rules": await n(DetectionRule),
        "detection_coverage": await n(DetectionCoverage),
        "ai_watchlist": await n(AIWatchItem),
        "ai_scans": await n(AIScan),
        "collector_schedules": await n(CollectorSchedule),
        "collector_runs": await n(CollectorRun),
        "alert_channels": await n(AlertChannel),
        "alert_rules": await n(AlertRule),
        "alert_deliveries": await n(AlertDelivery),
        "takedown_requests": await n(TakedownRequest),
    }


async def seed_demo(
    *,
    slug: str = "demo",
    name: str = DEMO_BRAND,
    reset: bool = False,
) -> SeedSummary:
    """Create or refresh a demo tenant. Idempotent unless ``reset`` is true."""
    discover()
    if reset:
        await reset_demo_tenant(slug)
    tenant = await _ensure_tenant(name, slug)
    # Per-tenant sender identity + sharing defaults (MISP push stays off).
    async with admin_session() as s:
        row = await s.get(Tenant, tenant.id)
        if row is not None:
            settings = dict(row.settings or {})
            settings.setdefault("contact_name", f"{DEMO_BRAND} Abuse Desk")
            settings.setdefault("contact_email", "abuse@demobank.example.invalid")
            sharing = dict(settings.get("sharing") or {})
            sharing.setdefault("default_tlp", TLP.AMBER.value)
            sharing.setdefault("misp_push_enabled", False)
            settings["sharing"] = sharing
            row.settings = settings
    async with tenant_session(tenant.id) as session:
        await _seed_assets(session, tenant.id)
        await _seed_exposure(session, tenant.id)
        await _seed_fraud(session, tenant.id)
        await _seed_identity(session, tenant.id)
        await _seed_darkweb(session, tenant.id)
        await _seed_surface(session, tenant.id)
        await _seed_cases(session, tenant.id)
        await _seed_detection(session, tenant.id)
        await _seed_ai_threats(session, tenant.id)
        await _seed_collectors(session, tenant.id)
        await _seed_alerts(session, tenant.id)
        await _seed_takedowns(session, tenant.id)
        await _seed_sharing_tlp(session)
        counts = await _counts(session)
    api_key = await _mint_api_key(tenant.id)
    return SeedSummary(
        tenant_id=tenant.id,
        slug=slug,
        name=name,
        api_key=api_key,
        counts=counts,
    )


async def _seed_sharing_tlp(session) -> None:
    """Stamp TLP on demo findings so Sharing / TAXII demos show amber + a RED holdback."""
    findings = (
        (await session.execute(select(Finding).order_by(Finding.risk_score.desc()).limit(8)))
        .scalars()
        .all()
    )
    if not findings:
        return
    # Highest-risk finding stays internal (TLP:RED — never exported).
    findings[0].tlp = TLP.RED.value
    # Leave some NULL so tenant default_tlp applies at export time.
    for f in findings[1:4]:
        f.tlp = None
    for f in findings[4:]:
        f.tlp = TLP.GREEN.value
