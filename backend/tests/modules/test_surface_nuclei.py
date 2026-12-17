"""Nuclei JSONL parsing and safe tag filter."""

import uuid
from pathlib import Path

from sqlalchemy import func, select

from koopa.db import tenant_session
from koopa.modules.surface import service
from koopa.modules.surface.models import SurfaceExposure
from koopa.modules.surface.nuclei_parse import (
    NucleiFinding,
    excluded_tags,
    is_actionable_nuclei_info,
    is_safe_template,
    nuclei_info_is_inventory_metadata,
    parse_nuclei_line,
)
from koopa.modules.surface.settings import default_nuclei_allowlist

FIXTURE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "live" / "surface.vuln-scan" / "nuclei.jsonl"
)


def test_excluded_tags_filter():
    banned = excluded_tags("intrusive,dos,fuzzing,brute")
    assert not is_safe_template(["cves", "intrusive"], banned)
    assert is_safe_template(["cves", "demo"], banned)

    for tag in ("dos", "fuzzing", "brute"):
        assert not is_safe_template([tag], banned)


def test_parse_fixture_skips_intrusive():
    banned = excluded_tags("intrusive,dos,fuzzing,brute")
    lines = FIXTURE.read_text(encoding="utf-8").splitlines()
    findings = [parse_nuclei_line(ln, banned_tags=banned) for ln in lines]
    assert findings[0] is not None
    assert findings[0].cve_ids == ["CVE-2024-34001"]
    assert findings[1] is None


def test_allowlist_file_readable():
    path = default_nuclei_allowlist()
    lines = [
        ln.strip()
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.startswith("#")
    ]
    assert "cves/" in lines or "exposures/" in lines


def test_info_severity_maps_to_inventory_unless_actionable():
    issuer = NucleiFinding(
        template_id="ssl/ssl-issuer",
        name="SSL Issuer Detection",
        severity="info",
        host="www.example.com",
        matched_at="https://www.example.com",
        tags=["ssl", "tls"],
    )
    waf = NucleiFinding(
        template_id="dns/waf-detect",
        name="WAF Detection",
        severity="info",
        host="example.com",
        matched_at="example.com",
        tags=["dns", "waf"],
    )
    expired = NucleiFinding(
        template_id="ssl/ssl-expired",
        name="Expired SSL Certificate",
        severity="info",
        host="old.example.com",
        matched_at="https://old.example.com",
        tags=["ssl"],
    )
    medium = NucleiFinding(
        template_id="ssl/weak-cipher-suites",
        name="Weak Cipher Suites",
        severity="medium",
        host="example.com",
        matched_at="https://example.com",
        tags=["ssl"],
    )
    assert nuclei_info_is_inventory_metadata(issuer)
    assert nuclei_info_is_inventory_metadata(waf)
    assert not is_actionable_nuclei_info(issuer)
    assert is_actionable_nuclei_info(expired)
    assert not nuclei_info_is_inventory_metadata(expired)
    assert not nuclei_info_is_inventory_metadata(medium)


async def test_ingest_nuclei_info_stores_attributes_not_exposure(client):
    a = await client.post(
        "/v1/assets",
        json={"type": "domain", "value": "demobank.com.pk", "criticality": 5},
    )
    assert a.status_code == 201, a.text
    tenant_id = client.tenant_id
    async with tenant_session(tenant_id) as session:
        host, _ = await service.upsert_host(
            session,
            tenant_id,
            "portal.demobank.com.pk",
            "demobank.com.pk",
            matched_asset_id=uuid.UUID(a.json()["id"]),
        )
        info = NucleiFinding(
            template_id="ssl/ssl-issuer",
            name="SSL Issuer Detection",
            severity="info",
            host="portal.demobank.com.pk",
            matched_at="https://portal.demobank.com.pk",
            tags=["ssl"],
        )
        actionable = NucleiFinding(
            template_id="ssl/ssl-expired",
            name="Expired SSL",
            severity="info",
            host="portal.demobank.com.pk",
            matched_at="https://portal.demobank.com.pk",
            tags=["ssl"],
        )
        assert await service.ingest_nuclei(session, tenant_id, host, info) is None
        ev = await service.ingest_nuclei(session, tenant_id, host, actionable)
        assert ev is not None
        await session.flush()
        await session.refresh(host)
        meta = (host.attributes or {}).get("nuclei_info") or []
        assert any(d.get("template_id") == "ssl/ssl-issuer" for d in meta)
        n = await session.scalar(
            select(func.count())
            .select_from(SurfaceExposure)
            .where(
                SurfaceExposure.tenant_id == tenant_id,
                SurfaceExposure.source == "surface.vuln-scan",
            )
        )
        assert n == 1
