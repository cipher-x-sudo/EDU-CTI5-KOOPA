"""``koopa verify-collectors``: run collectors against live sources or recorded fixtures.

Without ``--ingest``, events are evaluated in-memory (accept/reject) and nothing is
persisted. Helpers (RDAP, PyPI, npm, Hugging Face, analyst LLM/SMTP) appear as rows in
the same status table.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select

from koopa.bus import commit_and_publish_changes
from koopa.collectors import CollectorContext, NotConfigured, registry
from koopa.collectors.runner import build_context, tenant_id_for
from koopa.core.models import Asset, Tenant
from koopa.core.models.enums import AssetType
from koopa.core.pipeline.events import RawEvent
from koopa.core.pipeline.matcher import AssetMatcher, AssetRef
from koopa.core.pipeline.processor import evaluate_acceptance, process_event
from koopa.db import admin_session, tenant_session
from koopa.modules import discover

USER_AGENT = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"
# Installed wheels (Docker image) do not ship tests/; use a writable temp dir there.
_CHECKOUT_FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "live"
FIXTURES_ROOT = (
    _CHECKOUT_FIXTURES
    if _CHECKOUT_FIXTURES.is_dir()
    else Path(tempfile.gettempdir()) / "koopa" / "fixtures" / "live"
)
DEFAULT_OUTPUT = Path("scratch") / "verify-collectors"


@dataclass
class VerifyOptions:
    tenant: str = "verify-hbl"
    brand: str = "HBL"
    domains: list[str] = field(default_factory=lambda: ["hbl.com", "hblibank.com.pk"])
    only: list[str] | None = None
    live: bool = False
    record: bool = False
    ingest: bool = False
    output_dir: Path = field(default_factory=lambda: DEFAULT_OUTPUT)
    fixtures_dir: Path = field(default_factory=lambda: FIXTURES_ROOT)


@dataclass
class Row:
    name: str
    status: str  # ok | ok-empty | not-configured | not-verified | error | skipped
    events: int = 0
    accepted: int = 0
    findings: int = 0
    duration_s: float = 0.0
    notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _matcher_from_assets(assets: list[dict[str, Any]]) -> AssetMatcher:
    refs = [
        AssetRef(
            uuid.UUID(str(a["id"])) if a.get("id") else uuid.uuid4(),
            a["type"],
            a["value"],
            int(a.get("criticality", 3)),
            a.get("attributes") or {},
        )
        for a in assets
    ]
    return AssetMatcher(refs)


def _hbl_assets(brand: str, domains: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [
        {
            "id": str(uuid.uuid4()),
            "type": "brand",
            "value": brand,
            "attributes": {"aliases": [brand, brand.lower()]},
            "criticality": 5,
        }
    ]
    for d in domains:
        out.append(
            {
                "id": str(uuid.uuid4()),
                "type": "domain",
                "value": d.strip().lower(),
                "attributes": {},
                "criticality": 5,
            }
        )
    return out


async def ensure_tenant_assets(slug: str, brand: str, domains: list[str]) -> uuid.UUID:
    """Create the verify tenant (and HBL assets) when missing; return tenant id."""
    from koopa.cli import create_tenant

    async with admin_session() as s:
        tenant = (await s.execute(select(Tenant).where(Tenant.slug == slug))).scalar_one_or_none()
    if tenant is None:
        tenant = await create_tenant(f"{brand} Verify", slug)
    tid = tenant.id
    async with tenant_session(tid) as s:
        existing = {
            (a.type, a.value.lower()) for a in (await s.execute(select(Asset))).scalars().all()
        }
        if ("brand", brand.lower()) not in existing:
            s.add(
                Asset(
                    tenant_id=tid,
                    type=AssetType.BRAND.value,
                    value=brand,
                    criticality=5,
                    attributes={"aliases": [brand, brand.lower()]},
                )
            )
        for d in domains:
            key = ("domain", d.strip().lower())
            if key not in existing:
                s.add(
                    Asset(
                        tenant_id=tid,
                        type=AssetType.DOMAIN.value,
                        value=d.strip().lower(),
                        criticality=5,
                        attributes={},
                    )
                )
    return tid


def _safe_configs(
    opts: VerifyOptions, lookalike_domains: list[str] | None = None
) -> dict[str, dict[str, Any]]:
    """Small, gentle configs for each collector under the HBL passive rules."""
    domains = [d.strip().lower() for d in opts.domains]
    brand = opts.brand
    reports_fixture = FIXTURES_ROOT / "fraud.reports-file" / "sample_complaints.jsonl"
    lookalikes = (lookalike_domains or [])[:5]
    return {
        "exposure.typosquat": {
            "domains": domains[:1],  # one seed domain keeps DNS gentle
            "max_candidates": 120,
            "dns_concurrency": 10,
            "dns_timeout": 5.0,
            # System DNS by default; module falls back to public resolvers on timeout.
            "dns_fallback_on_timeout": True,
            "dictionary": ["bank", "login", "secure", "online", "pk"],
            "fuzzers": [
                "omission",
                "transposition",
                "replacement",
                "hyphenation",
                "tld-swap",
                "homoglyph",
                "dictionary",
                "addition",
            ],
        },
        "exposure.ct-stream": {
            "ct_backend": "auto",
            "ct_max_events": 10,
            "crtsh_limit": 25,
            "crtsh_queries": [f"%.{d}" for d in domains] + [brand.lower()],
            "ct_min_score": 0.75,
            "certstream_open_timeout": 5.0,
            "certstream_listen_seconds": 15.0,
            "http_user_agent": USER_AGENT,
        },
        "exposure.page-check": {
            "domains": lookalikes,
            "fetch_official": False,  # do not GET owned brand sites
            "page_concurrency": 2,
            "page_max_findings": 5,
            "http_timeout": 8.0,
            "http_max_bytes": 500_000,
            "http_user_agent": USER_AGENT,
        },
        "exposure.phish-feeds": {
            "http_timeout": 15.0,
            "http_user_agent": USER_AGENT,
        },
        "fraud.reports-file": {
            "path": str(reports_fixture),
            "store": False,
            "require_match": False,
            "max_records": 20,
        },
        "fraud.telegram": {},  # credentials required
        "ai_threats.model-watch": {
            "brand_search": True,
            "brand_search_limit": 5,
            "persist_scans": False,
            "http_timeout": 20.0,
            "max_files_per_repo": 5,
            "max_fetch_mb": 4,
            "scan_custom_code": False,
        },
        "ai_threats.package-watch": {
            "brand_search": True,
            "brand_search_limit": 5,
            "typosquat_candidates": 15,
            "include_popular": False,
            "persist_scans": False,
            "concurrency": 4,
            "http_timeout": 20.0,
            "max_archive_mb": 2,
        },
        "identity.hudsonrock": {
            "min_total": 1,
            **({} if opts.live else {"fake": True}),
        },
        "identity.stealer-import": {
            "path": str(FIXTURES_ROOT / "identity.stealer-import" / "sample_stealer.txt"),
            "require_match": False,
        },
        "identity.hibp": {},
        "identity.secret-leaks": {
            "limit": 5,
            **({} if opts.live else {"fake": True}),
        },
        "darkweb.ransomware-feed": {
            "limit": 25,
            **({} if opts.live else {"fake": True, "records": []}),
        },
        "darkweb.onion-watch": (
            # Live + Tor OFF → NotConfigured; offline uses HTML fixtures only.
            {}
            if opts.live
            else {
                "fake": True,
                "pages": {
                    "http://exampleleakaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion/": (
                        FIXTURES_ROOT / "darkweb.onion-watch" / "index.html"
                    ).read_text(encoding="utf-8")
                    if (FIXTURES_ROOT / "darkweb.onion-watch" / "index.html").is_file()
                    else ""
                },
            }
        ),
        "darkweb.telegram": {},
        "darkweb.keyword-feed": {
            "path": str(FIXTURES_ROOT / "darkweb.keyword-feed" / "mentions.json"),
        },
        "surface.subdomains": {},
        "surface.email-security": {
            "fake": True,
            "dns": {
                domains[0]: ["v=spf1 -all"],
                f"_dmarc.{domains[0]}": [f"v=DMARC1; p=reject; rua=mailto:dmarc@{domains[0]}"],
            },
        }
        if not opts.live
        else {},
        "surface.http-probe": {
            "jsonl_path": str(FIXTURES_ROOT / "surface.http-probe" / "httpx.jsonl"),
        },
        "surface.vuln-scan": {
            "jsonl_path": str(FIXTURES_ROOT / "surface.vuln-scan" / "nuclei.jsonl"),
            "fake": True,
            "kev_cves": ["CVE-2024-34001"],
            "epss_scores": {"CVE-2024-34001": 0.72},
        },
        "surface.tls-cert": {},
    }


def _trim_for_fixture(obj: Any, *, max_str: int = 2000) -> Any:
    if isinstance(obj, dict):
        return {k: _trim_for_fixture(v, max_str=max_str) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_trim_for_fixture(v, max_str=max_str) for v in obj[:40]]
    if isinstance(obj, str) and len(obj) > max_str:
        return obj[:max_str] + "…"
    return obj


def _redact(obj: Any) -> Any:
    """Strip emails / tokens / secrets from recorded fixtures."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            lk = str(k).lower()
            if any(s in lk for s in ("email", "token", "password", "secret", "api_key", "hash")):
                out[k] = "[redacted]"
            else:
                out[k] = _redact(v)
        return out
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    if isinstance(obj, str) and "@" in obj and "." in obj.split("@")[-1]:
        return "[redacted-email]"
    return obj


def save_fixture(collector: str, name: str, payload: Any, fixtures_dir: Path) -> Path:
    dest = fixtures_dir / collector
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / name
    cleaned = _redact(_trim_for_fixture(payload))
    path.write_text(json.dumps(cleaned, indent=2, default=str)[:180_000], encoding="utf-8")
    return path


async def _accept_events(
    events: list[RawEvent],
    matcher: AssetMatcher,
    *,
    ingest: bool,
    tenant_id: uuid.UUID,
) -> tuple[int, int]:
    accepted = 0
    findings = 0
    if ingest:
        async with tenant_session(tenant_id) as s:
            results = []
            for ev in events:
                result = await process_event(s, tenant_id, ev, matcher)
                results.append(result)
                if result.accepted:
                    accepted += 1
                if result.created:
                    findings += 1
            await commit_and_publish_changes(s, tenant_id, results)
        return accepted, findings
    for ev in events:
        if evaluate_acceptance(ev, matcher).accepted:
            accepted += 1
    return accepted, 0


def classify_verify_status(
    *,
    events: int,
    source_ok: bool | None = None,
    source_error: str | None = None,
) -> tuple[str, str]:
    """Map a live run to ok / ok-empty / not-verified.

    ``ok-empty`` only when the source answered successfully with zero matches.
    A failed source with no data is ``not-verified`` (never disguised as ok-empty).
    """
    if events:
        return "ok", ""
    if source_ok is False or (source_error and source_ok is not True):
        detail = source_error or "source failed"
        return "not-verified", f"source error: {detail}"
    return "ok-empty", ""


async def _run_collector(
    name: str,
    ctx: CollectorContext,
    *,
    limit: int | None = 50,
) -> tuple[list[RawEvent], dict[str, Any], list[str], bool | None, str | None]:
    from koopa.collectors import SourceFailed

    discover()
    cls = registry().get(name)
    if cls is None:
        raise LookupError(f"unknown collector: {name}")
    inst = cls()
    events: list[RawEvent] = []
    try:
        async for ev in inst.run(ctx):
            events.append(ev)
            if limit is not None and len(events) >= limit:
                break
    except SourceFailed as exc:
        stats = dict(getattr(inst, "stats", {}) or {})
        notes = list(getattr(inst, "notes", []) or [])
        source_error = getattr(inst, "source_error", None) or str(exc)
        if str(exc) not in notes:
            notes.append(str(exc))
        return events, stats, notes, False, source_error
    stats = dict(getattr(inst, "stats", {}) or {})
    notes = list(getattr(inst, "notes", []) or [])
    source_ok = getattr(inst, "source_ok", None)
    source_error = getattr(inst, "source_error", None)
    return events, stats, notes, source_ok, source_error


async def _verify_typosquat(
    opts: VerifyOptions, ctx: CollectorContext, matcher: AssetMatcher, cfg: dict[str, Any]
) -> tuple[Row, list[str]]:
    t0 = time.perf_counter()
    lookalikes: list[str] = []
    source_ok: bool | None = True
    source_error: str | None = None
    try:
        if not opts.live:
            fixture = opts.fixtures_dir / "exposure.typosquat" / "events.json"
            if not fixture.is_file():
                return (
                    Row(
                        "exposure.typosquat",
                        "not-verified",
                        notes="no fixture; re-run with --live --record",
                        duration_s=time.perf_counter() - t0,
                    ),
                    [],
                )
            raw = json.loads(fixture.read_text(encoding="utf-8"))
            events = [RawEvent.model_validate(e) for e in raw.get("events", [])]
            lookalikes = list(raw.get("lookalikes") or [])
            notes = "fixture replay"
        else:
            events, stats, notes_l, source_ok, source_error = await _run_collector(
                "exposure.typosquat", ctx
            )
            # Prefer brand-containing lookalikes for page-check.
            brand_key = opts.brand.lower().replace(" ", "")
            lookalikes = [
                e.observables[0].value
                for e in events
                if e.observables and brand_key in e.observables[0].value.lower().replace("-", "")
            ]
            if not lookalikes:
                lookalikes = [e.observables[0].value for e in events if e.observables][:5]
            notes = (
                f"registered={stats.get('registered', 0)} candidates={stats.get('candidates', 0)}"
            )
            if notes_l:
                notes = f"{notes}; {'; '.join(notes_l)}"
            # All-timeout DNS with zero registrations → source failure, not ok-empty.
            if (
                not events
                and stats.get("candidates", 0) > 0
                and stats.get("registered", 0) == 0
                and source_ok is None
            ):
                source_ok = False
                source_error = (
                    source_error or "DNS returned no registrations (possible resolver failure)"
                )
            if opts.record:
                save_fixture(
                    "exposure.typosquat",
                    "events.json",
                    {
                        "recorded_at": datetime.now(UTC).isoformat(),
                        "lookalikes": lookalikes[:20],
                        "stats": stats,
                        "events": [e.model_dump(mode="json") for e in events[:15]],
                    },
                    opts.fixtures_dir,
                )
        accepted, findings = await _accept_events(
            events, matcher, ingest=opts.ingest, tenant_id=ctx.tenant_id
        )
        status, status_note = classify_verify_status(
            events=len(events),
            source_ok=source_ok if opts.live else True,
            source_error=source_error,
        )
        if status_note:
            notes = f"{status_note}; {notes}" if notes else status_note
        return (
            Row(
                "exposure.typosquat",
                status,
                len(events),
                accepted,
                findings,
                time.perf_counter() - t0,
                notes,
            ),
            lookalikes,
        )
    except NotConfigured as exc:
        return (
            Row(
                "exposure.typosquat",
                "not-configured",
                duration_s=time.perf_counter() - t0,
                notes=str(exc),
            ),
            [],
        )
    except Exception as exc:  # noqa: BLE001
        return (
            Row(
                "exposure.typosquat",
                "error",
                duration_s=time.perf_counter() - t0,
                notes=f"{type(exc).__name__}: {exc}",
            ),
            [],
        )


def _assets_scan_authorized(assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for a in assets:
        row = dict(a)
        if row.get("type") in ("domain", "ip_range"):
            attrs = dict(row.get("attributes") or {})
            attrs["scan_authorized"] = True
            row["attributes"] = attrs
        out.append(row)
    return out


async def _verify_surface_subdomains_live(opts: VerifyOptions) -> Row:
    t0 = time.perf_counter()
    name = "surface.subdomains"
    try:
        from koopa.modules.surface.crtsh import CrtshClient

        domains = [d.strip().lower() for d in opts.domains if d.strip()]
        client = CrtshClient(
            [f"%.{d}" for d in domains[:2]],
            limit=30,
            user_agent=USER_AGENT,
        )
        names: set[str] = set()
        async for entry in client.entries():
            names.update(entry.domains)
        status = "ok" if client.ok else "not-verified"
        note = f"live passive crt.sh; unique_names={len(names)}; no ingest"
        return Row(name, status, duration_s=time.perf_counter() - t0, notes=note)
    except Exception as exc:  # noqa: BLE001
        return Row(
            name,
            "error",
            duration_s=time.perf_counter() - t0,
            notes=f"{type(exc).__name__}: {exc}",
        )


async def _verify_surface_email_live(opts: VerifyOptions) -> Row:
    t0 = time.perf_counter()
    name = "surface.email-security"
    try:
        from koopa.modules.surface.email_security import DnspythonResolver, audit_domain

        domain = opts.domains[0].strip().lower()
        audit = audit_domain(domain, DnspythonResolver())
        note = f"live passive DNS; score={audit.score}; issues={len(audit.issues)}; not stored"
        return Row(name, "ok", duration_s=time.perf_counter() - t0, notes=note)
    except Exception as exc:  # noqa: BLE001
        return Row(
            name,
            "error",
            duration_s=time.perf_counter() - t0,
            notes=f"{type(exc).__name__}: {exc}",
        )


async def _helper_kev(opts: VerifyOptions) -> Row:
    t0 = time.perf_counter()
    name = "helper.kev"
    try:
        if not opts.live:
            fixture = opts.fixtures_dir / "helper.kev" / "catalog.json"
            if fixture.is_file():
                raw = json.loads(fixture.read_text(encoding="utf-8"))
                n = len(raw.get("vulnerabilities") or [])
                return Row(
                    name, "ok", 1, 1, 0, time.perf_counter() - t0, f"fixture replay; cves={n}"
                )
            return Row(
                name, "not-verified", duration_s=time.perf_counter() - t0, notes="no fixture"
            )
        from koopa.modules.surface.kev import KevClient

        cat = await KevClient().fetch()
        n = len(cat.cves)
        if opts.record:
            save_fixture(
                "helper.kev",
                "catalog.json",
                {"vulnerabilities": list(cat.cves.values())[:8]},
                opts.fixtures_dir,
            )
        return Row(
            name,
            "ok",
            events=1,
            accepted=1,
            duration_s=time.perf_counter() - t0,
            notes=f"live reachability; catalog_size={n}",
        )
    except Exception as exc:  # noqa: BLE001
        return Row(
            name,
            "not-verified",
            duration_s=time.perf_counter() - t0,
            notes=f"{type(exc).__name__}: {exc}",
        )


async def _helper_epss(opts: VerifyOptions) -> Row:
    t0 = time.perf_counter()
    name = "helper.epss"
    probe = "CVE-2024-0001"
    try:
        if not opts.live:
            fixture = opts.fixtures_dir / "helper.epss" / "scores.json"
            if fixture.is_file():
                return Row(name, "ok", 1, 1, 0, time.perf_counter() - t0, "fixture replay")
            return Row(
                name, "not-verified", duration_s=time.perf_counter() - t0, notes="no fixture"
            )
        from koopa.modules.surface.epss import EpssClient

        scores = await EpssClient().lookup([probe])
        val = scores.get(probe)
        if opts.record:
            save_fixture(
                "helper.epss",
                "scores.json",
                {"data": [{"cve": probe, "epss": val}]},
                opts.fixtures_dir,
            )
        return Row(
            name,
            "ok",
            events=1,
            accepted=1,
            duration_s=time.perf_counter() - t0,
            notes=f"live reachability; {probe} epss={val}",
        )
    except Exception as exc:  # noqa: BLE001
        return Row(
            name,
            "not-verified",
            duration_s=time.perf_counter() - t0,
            notes=f"{type(exc).__name__}: {exc}",
        )


async def _verify_ransomware_feed(
    opts: VerifyOptions,
    ctx: CollectorContext,
    matcher: AssetMatcher,
) -> Row:
    """Live/offline ransomware.live check — never ingests; notes search hit counts."""
    t0 = time.perf_counter()
    name = "darkweb.ransomware-feed"
    try:
        from koopa.modules.darkweb.feed import FakeRansomwareFeed, make_feed, parse_victim_record
        from koopa.modules.darkweb.match import match_victim, reject_reason

        if not opts.live:
            fixture = opts.fixtures_dir / name / "recentvictims.json"
            search_fix = opts.fixtures_dir / name / "searchvictims_HBL.json"
            if fixture.is_file():
                raw = json.loads(fixture.read_text(encoding="utf-8"))
                records = [
                    parse_victim_record(x, source="ransomware.live", snippet_max=500)
                    for x in (raw if isinstance(raw, list) else [])
                    if isinstance(x, dict)
                ]
                feed: Any = FakeRansomwareFeed(records)
                note = "fixture replay"
            else:
                feed = make_feed({"fake": True, "records": []})
                note = "fake empty"
            search_hits: list = []
            if search_fix.is_file():
                sraw = json.loads(search_fix.read_text(encoding="utf-8"))
                search_hits = [
                    parse_victim_record(x, source="ransomware.live", snippet_max=500)
                    for x in (sraw if isinstance(sraw, list) else [])
                    if isinstance(x, dict)
                ]
                note = f"{note}; search fixture={len(search_hits)}"
        else:
            feed = make_feed({})
            note = "live; no ingest"
            search_hits = []

        recent = await feed.recent_victims(limit=25)
        search_note = ""
        if opts.live:
            await asyncio.sleep(61)
            try:
                search_hits = await feed.search("HBL", limit=10)
                search_note = "live search HBL"
            except Exception as exc:  # noqa: BLE001
                search_note = f"search soft-fail:{type(exc).__name__}"
                search_hits = []

        # Score search hits through the matcher — never ingest.
        searched = len(search_hits)
        search_matched = 0
        reject_reasons: list[str] = []
        for rec in search_hits:
            hit = match_victim(
                matcher,
                victim_name=rec.victim,
                victim_domain=rec.domain,
                victim_country=rec.country or None,
                victim_activity=rec.activity or None,
                min_confidence=0.6,
            )
            if hit:
                search_matched += 1
            else:
                why = reject_reason(
                    matcher,
                    victim_name=rec.victim,
                    victim_domain=rec.domain,
                    victim_country=rec.country or None,
                    victim_activity=rec.activity or None,
                    min_confidence=0.6,
                )
                label = (rec.domain or rec.victim or "?")[:48]
                reject_reasons.append(f"{label}:{why}")
        search_rejected = searched - search_matched
        reason_bits = ", ".join(reject_reasons[:8])
        match_summary = (
            f"searched={searched}, matched={search_matched}, "
            f"rejected={search_rejected}" + (f" ({reason_bits})" if reason_bits else "")
        )

        recent_matched = 0
        for rec in recent:
            if match_victim(
                matcher,
                victim_name=rec.victim,
                victim_domain=rec.domain,
                victim_country=rec.country or None,
                victim_activity=rec.activity or None,
                min_confidence=0.6,
            ):
                recent_matched += 1
        status, extra = classify_verify_status(events=search_matched, source_ok=True)
        # Source answered; prefer ok / ok-empty from search match count (no ingest).
        if recent is not None or search_hits is not None:
            status = "ok" if search_matched else "ok-empty"
        notes = f"{note}; recent={len(recent)} recent_matches={recent_matched}; {match_summary}"
        if search_note:
            notes = f"{notes}; {search_note}"
        if extra:
            notes = f"{notes}; {extra}"
        if opts.record and opts.live and search_hits:
            save_fixture(
                name,
                "searchvictims_HBL.json",
                [
                    {
                        "victim": r.victim,
                        "group": r.group,
                        "domain": r.domain or "",
                        "country": r.country or "",
                        "activity": r.activity or "",
                        "attackdate": r.attackdate.isoformat() if r.attackdate else None,
                        "discovered": r.discovered.isoformat() if r.discovered else None,
                        "description": (r.description or "")[:240],
                        "claim_url": r.claim_url or "",
                        "url": "",
                    }
                    for r in search_hits[:8]
                ],
                opts.fixtures_dir,
            )
        return Row(
            name,
            status,
            events=search_matched,
            accepted=search_matched,
            duration_s=time.perf_counter() - t0,
            notes=notes[:400],
        )
    except NotConfigured as exc:
        return Row(name, "not-configured", duration_s=time.perf_counter() - t0, notes=str(exc))
    except Exception as exc:  # noqa: BLE001
        return Row(
            name,
            "error",
            duration_s=time.perf_counter() - t0,
            notes=f"{type(exc).__name__}: {exc}",
        )


async def _verify_named(
    name: str,
    opts: VerifyOptions,
    ctx: CollectorContext,
    matcher: AssetMatcher,
) -> Row:
    t0 = time.perf_counter()
    source_ok: bool | None = True
    source_error: str | None = None
    try:
        offline_runnable = {
            "fraud.reports-file",
            "identity.hudsonrock",
            "identity.stealer-import",
            "identity.hibp",
            "identity.secret-leaks",
            "darkweb.ransomware-feed",
            "darkweb.onion-watch",
            "darkweb.telegram",
            "darkweb.keyword-feed",
            "surface.subdomains",
            "surface.email-security",
            "surface.http-probe",
            "surface.vuln-scan",
            "surface.tls-cert",
        }
        if not opts.live and name not in offline_runnable:
            fixture = opts.fixtures_dir / name / "events.json"
            if not fixture.is_file():
                return Row(
                    name,
                    "not-verified",
                    duration_s=time.perf_counter() - t0,
                    notes="no fixture; re-run with --live --record",
                )
            raw = json.loads(fixture.read_text(encoding="utf-8"))
            events = [RawEvent.model_validate(e) for e in raw.get("events", [])]
            note = "fixture replay"
            stats: dict[str, Any] = raw.get("stats") or {}
            extra_notes = list(raw.get("notes") or [])
        else:
            if name == "fraud.telegram":
                api_id = os.environ.get("KOOPA_TELEGRAM_API_ID")
                api_hash = os.environ.get("KOOPA_TELEGRAM_API_HASH")
                if not api_id or not api_hash:
                    return Row(
                        name,
                        "not-verified",
                        duration_s=time.perf_counter() - t0,
                        notes="missing KOOPA_TELEGRAM_API_ID / KOOPA_TELEGRAM_API_HASH",
                    )
            if (
                name == "identity.secret-leaks"
                and opts.live
                and not os.environ.get("KOOPA_GITHUB_TOKEN")
            ):
                return Row(
                    name,
                    "not-configured",
                    duration_s=time.perf_counter() - t0,
                    notes="missing KOOPA_GITHUB_TOKEN",
                )
            events, stats, extra_notes, source_ok, source_error = await _run_collector(name, ctx)
            note = ""
            if opts.record and opts.live:
                dest = opts.fixtures_dir / name / "events.json"
                # Do not clobber a useful fixture with an empty live miss (e.g. flaky crt.sh).
                if events or not dest.is_file() or dest.stat().st_size < 50:
                    save_fixture(
                        name,
                        "events.json",
                        {
                            "recorded_at": datetime.now(UTC).isoformat(),
                            "stats": stats,
                            "notes": extra_notes,
                            "events": [e.model_dump(mode="json") for e in events[:15]],
                        },
                        opts.fixtures_dir,
                    )
                elif not events:
                    note = "empty live run; kept prior fixture"
        accepted, findings = await _accept_events(
            events, matcher, ingest=opts.ingest, tenant_id=ctx.tenant_id
        )
        bits = [note, *extra_notes]
        if stats:
            bits.append("stats=" + json.dumps(stats, default=str)[:120])
        status, status_note = classify_verify_status(
            events=len(events),
            source_ok=True if not opts.live else source_ok,
            source_error=source_error,
        )
        if status_note:
            bits.insert(0, status_note)
        return Row(
            name,
            status,
            len(events),
            accepted,
            findings,
            time.perf_counter() - t0,
            "; ".join(b for b in bits if b),
        )
    except NotConfigured as exc:
        # Missing credentials → not-configured; CT/source both-down → not-verified.
        msg = str(exc)
        status = (
            "not-verified"
            if msg.lower().startswith("ct unavailable") or "source" in msg.lower()
            else "not-configured"
        )
        notes = f"source error: {msg}" if status == "not-verified" else msg
        return Row(
            name,
            status,
            duration_s=time.perf_counter() - t0,
            notes=notes,
        )
    except Exception as exc:  # noqa: BLE001
        return Row(
            name,
            "error",
            duration_s=time.perf_counter() - t0,
            notes=f"{type(exc).__name__}: {exc}",
        )


async def _helper_rdap(opts: VerifyOptions) -> Row:
    t0 = time.perf_counter()
    domain = opts.domains[0]
    try:
        if not opts.live:
            path = opts.fixtures_dir / "helper.rdap" / "domain.json"
            if not path.is_file():
                return Row(
                    "helper.rdap",
                    "not-verified",
                    duration_s=time.perf_counter() - t0,
                    notes="no fixture",
                )
            payload = json.loads(path.read_text(encoding="utf-8"))
            note = "fixture replay"
        else:
            from koopa.takedowns.contacts import HttpxRdapClient, parse_domain_rdap

            client = HttpxRdapClient()
            try:
                payload = await client.domain(domain)
            finally:
                await client.aclose()
            if opts.record:
                save_fixture("helper.rdap", "domain.json", payload, opts.fixtures_dir)
            contacts = parse_domain_rdap(payload)
            note = f"{domain}: {len(contacts)} abuse contact(s)"
        return Row("helper.rdap", "ok", 1, 1, 0, time.perf_counter() - t0, note)
    except Exception as exc:  # noqa: BLE001
        return Row(
            "helper.rdap",
            "error",
            duration_s=time.perf_counter() - t0,
            notes=f"{type(exc).__name__}: {exc}",
        )


async def _helper_registry(name: str, eco: str, pkg: str, opts: VerifyOptions) -> Row:
    t0 = time.perf_counter()
    try:
        from koopa.modules.ai_threats.settings import AIThreatSettings
        from koopa.modules.ai_threats.sources import HTTPRegistry

        if not opts.live:
            path = opts.fixtures_dir / name / "info.json"
            if not path.is_file():
                return Row(
                    name, "not-verified", duration_s=time.perf_counter() - t0, notes="no fixture"
                )
            info = json.loads(path.read_text(encoding="utf-8"))
            note = "fixture replay"
        else:
            reg = HTTPRegistry(AIThreatSettings(http_timeout=15.0))
            info = reg.info(eco, pkg)
            if info is None:
                return Row(
                    name,
                    "ok-empty",
                    duration_s=time.perf_counter() - t0,
                    notes=f"{eco}:{pkg} not found",
                )
            if opts.record:
                if eco == "pypi":
                    slim = {
                        "info": {
                            k: (info.get("info") or {}).get(k)
                            for k in ("name", "version", "summary", "home_page", "package_url")
                        },
                        "releases_count": len(info.get("releases") or {}),
                    }
                else:
                    slim = {
                        "name": info.get("name"),
                        "description": (info.get("description") or "")[:200],
                        "dist-tags": info.get("dist-tags"),
                        "versions_count": len(info.get("versions") or {}),
                        "homepage": (info.get("homepage") or info.get("url")),
                    }
                save_fixture(name, "info.json", slim, opts.fixtures_dir)
            note = f"{eco}:{pkg} ok"
        return Row(name, "ok", 1, 1, 0, time.perf_counter() - t0, note)
    except Exception as exc:  # noqa: BLE001
        return Row(
            name, "error", duration_s=time.perf_counter() - t0, notes=f"{type(exc).__name__}: {exc}"
        )


async def _helper_hf(opts: VerifyOptions) -> Row:
    t0 = time.perf_counter()
    token = os.environ.get("KOOPA_AI_HF_TOKEN")
    try:
        from koopa.modules.ai_threats.settings import AIThreatSettings
        from koopa.modules.ai_threats.sources import HuggingFaceHub

        settings = AIThreatSettings(http_timeout=15.0, brand_search_limit=5)
        hub = HuggingFaceHub(settings)
        if not opts.live:
            path = opts.fixtures_dir / "helper.huggingface" / "search.json"
            if not path.is_file():
                return Row(
                    "helper.huggingface",
                    "not-verified",
                    duration_s=time.perf_counter() - t0,
                    notes="no fixture",
                )
            rows = json.loads(path.read_text(encoding="utf-8"))
            note = f"fixture replay ({len(rows)} hits)"
        else:
            rows = await asyncio.to_thread(hub.search, opts.brand.lower(), 5)
            if opts.record:
                slim = [{"id": r.get("id") or r.get("modelId")} for r in rows[:10]]
                save_fixture("helper.huggingface", "search.json", slim, opts.fixtures_dir)
            note = f"search '{opts.brand.lower()}': {len(rows)} hits"
            if not token:
                note += "; public only (no KOOPA_AI_HF_TOKEN)"
        status = "ok" if rows else "ok-empty"
        return Row(
            "helper.huggingface", status, len(rows), len(rows), 0, time.perf_counter() - t0, note
        )
    except Exception as exc:  # noqa: BLE001
        return Row(
            "helper.huggingface",
            "error",
            duration_s=time.perf_counter() - t0,
            notes=f"{type(exc).__name__}: {exc}",
        )


async def _helper_analyst(opts: VerifyOptions) -> list[Row]:
    rows: list[Row] = []
    t0 = time.perf_counter()
    # fetch: public read-only GET of a lookalike-safe page (example.com) or skip live brand
    try:
        if opts.live:
            import httpx

            async with httpx.AsyncClient(
                timeout=10.0, headers={"User-Agent": USER_AGENT}, follow_redirects=True
            ) as client:
                r = await client.get("https://example.com/")
                r.raise_for_status()
                if opts.record:
                    save_fixture(
                        "helper.analyst-fetch",
                        "example.json",
                        {"status": r.status_code, "bytes": len(r.content), "url": str(r.url)},
                        opts.fixtures_dir,
                    )
            rows.append(
                Row(
                    "helper.analyst-fetch",
                    "ok",
                    1,
                    1,
                    0,
                    time.perf_counter() - t0,
                    "GET example.com",
                )
            )
        else:
            path = opts.fixtures_dir / "helper.analyst-fetch" / "example.json"
            if path.is_file():
                rows.append(
                    Row(
                        "helper.analyst-fetch",
                        "ok",
                        1,
                        1,
                        0,
                        time.perf_counter() - t0,
                        "fixture replay",
                    )
                )
            else:
                rows.append(
                    Row(
                        "helper.analyst-fetch",
                        "not-verified",
                        duration_s=time.perf_counter() - t0,
                        notes="no fixture",
                    )
                )
    except Exception as exc:  # noqa: BLE001
        rows.append(
            Row(
                "helper.analyst-fetch",
                "error",
                duration_s=time.perf_counter() - t0,
                notes=f"{type(exc).__name__}: {exc}",
            )
        )

    key = os.environ.get("KOOPA_ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
    rows.append(
        Row(
            "helper.analyst-llm",
            "not-verified" if not key else "ok",
            notes=(
                "missing KOOPA_ANTHROPIC_API_KEY"
                if not key
                else "key present (live LLM call skipped in verify)"
            ),
        )
    )
    smtp = os.environ.get("KOOPA_TAKEDOWN_SMTP_HOST") or os.environ.get("KOOPA_ALERTS_SMTP_HOST")
    rows.append(
        Row(
            "helper.smtp",
            "not-verified" if not smtp else "ok",
            notes=(
                "missing KOOPA_TAKEDOWN_SMTP_HOST"
                if not smtp
                else "SMTP host set (send test skipped)"
            ),
        )
    )
    return rows


def format_table(rows: list[Row]) -> str:
    headers = (
        "collector",
        "status",
        "events",
        "accepted",
        "findings",
        "duration",
        "notes",
    )
    cells = [
        [
            r.name,
            r.status,
            str(r.events),
            str(r.accepted),
            str(r.findings),
            f"{r.duration_s:.1f}s",
            (r.notes or "")[:80],
        ]
        for r in rows
    ]
    widths = [len(h) for h in headers]
    for row in cells:
        for i, c in enumerate(row):
            widths[i] = max(widths[i], len(c))
    line = " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    sep = "-+-".join("-" * widths[i] for i in range(len(headers)))
    body = [" | ".join(c.ljust(widths[i]) for i, c in enumerate(row)) for row in cells]
    return "\n".join([line, sep, *body])


async def run_verify(opts: VerifyOptions) -> list[Row]:
    discover()
    opts.output_dir.mkdir(parents=True, exist_ok=True)
    if opts.record:
        opts.fixtures_dir.mkdir(parents=True, exist_ok=True)

    # Ensure sample complaints fixture always exists for fraud.reports-file
    sample = FIXTURES_ROOT / "fraud.reports-file" / "sample_complaints.jsonl"
    if not sample.is_file():
        sample.parent.mkdir(parents=True, exist_ok=True)
        sample.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "text": "Someone called claiming to be HBL support and asked for OTP",
                            "number": "+923001112233",
                            "channel": "call",
                            "reported_at": "2026-01-10T10:00:00Z",
                        }
                    ),
                    json.dumps(
                        {
                            "text": "SMS from fake HBL link hbl-secure-login.com asking password",
                            "number": "+923004445566",
                            "channel": "sms",
                            "reported_at": "2026-01-11T11:00:00Z",
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )

    tid: uuid.UUID
    assets: list[dict[str, Any]]
    if opts.live or opts.ingest:
        tid = await ensure_tenant_assets(opts.tenant, opts.brand, opts.domains)
        ctx_base = await build_context(tid)
        # Prefer DB assets; fall back / merge brand domains if empty
        assets = ctx_base.assets or _hbl_assets(opts.brand, opts.domains)
        if not any(a["type"] == "domain" for a in assets):
            assets = _hbl_assets(opts.brand, opts.domains)
    else:
        try:
            tid = await tenant_id_for(opts.tenant)
            ctx_base = await build_context(tid)
            assets = ctx_base.assets or _hbl_assets(opts.brand, opts.domains)
        except Exception:  # noqa: BLE001 — offline fixture mode without DB
            tid = uuid.uuid4()
            assets = _hbl_assets(opts.brand, opts.domains)

    matcher = _matcher_from_assets(assets)
    configs = _safe_configs(opts)
    wanted = set(opts.only) if opts.only else None

    def include(name: str) -> bool:
        return wanted is None or name in wanted or any(name.startswith(w) for w in (wanted or []))

    rows: list[Row] = []
    lookalikes: list[str] = []

    if include("exposure.typosquat"):
        ctx = CollectorContext(tenant_id=tid, assets=assets, config=configs["exposure.typosquat"])
        row, lookalikes = await _verify_typosquat(opts, ctx, matcher, configs["exposure.typosquat"])
        rows.append(row)

    # refresh page-check domains from typosquat hits
    configs = _safe_configs(opts, lookalike_domains=lookalikes)
    if include("exposure.page-check") and not configs["exposure.page-check"]["domains"]:
        # without lookalikes, skip live page-check rather than hitting owned domains
        if opts.live:
            rows.append(
                Row(
                    "exposure.page-check",
                    "ok-empty",
                    notes="no lookalike candidates from typosquat; skipped owned-domain GETs",
                )
            )
        elif include("exposure.page-check"):
            rows.append(
                await _verify_named(
                    "exposure.page-check",
                    opts,
                    CollectorContext(
                        tenant_id=tid, assets=assets, config=configs["exposure.page-check"]
                    ),
                    matcher,
                )
            )
    elif include("exposure.page-check"):
        rows.append(
            await _verify_named(
                "exposure.page-check",
                opts,
                CollectorContext(
                    tenant_id=tid, assets=assets, config=configs["exposure.page-check"]
                ),
                matcher,
            )
        )

    if include("darkweb.ransomware-feed"):
        rows.append(
            await _verify_ransomware_feed(
                opts,
                CollectorContext(
                    tenant_id=tid,
                    assets=assets,
                    config=configs.get("darkweb.ransomware-feed") or {},
                ),
                matcher,
            )
        )

    for name in (
        "exposure.ct-stream",
        "exposure.phish-feeds",
        "fraud.reports-file",
        "fraud.telegram",
        "ai_threats.model-watch",
        "ai_threats.package-watch",
        "identity.hudsonrock",
        "identity.stealer-import",
        "identity.hibp",
        "identity.secret-leaks",
        "darkweb.onion-watch",
        "darkweb.telegram",
        "darkweb.keyword-feed",
    ):
        if not include(name):
            continue
        cfg = dict(configs.get(name) or {})
        rows.append(
            await _verify_named(
                name,
                opts,
                CollectorContext(tenant_id=tid, assets=assets, config=cfg),
                matcher,
            )
        )

    surface_active = ("surface.http-probe", "surface.vuln-scan")
    for name in (
        "surface.subdomains",
        "surface.email-security",
        "surface.tls-cert",
        *surface_active,
    ):
        if not include(name):
            continue
        if name == "surface.subdomains" and opts.live:
            rows.append(await _verify_surface_subdomains_live(opts))
            continue
        if name == "surface.email-security" and opts.live:
            rows.append(await _verify_surface_email_live(opts))
            continue
        if name in surface_active and opts.live:
            rows.append(
                Row(
                    name,
                    "skipped",
                    duration_s=0.0,
                    notes="active collector; fixture/lab only on live HBL passive verify",
                )
            )
            continue
        cfg = dict(configs.get(name) or {})
        ctx_assets = _assets_scan_authorized(assets) if name in surface_active else assets
        row = await _verify_named(
            name,
            opts,
            CollectorContext(tenant_id=tid, assets=ctx_assets, config=cfg),
            matcher,
        )
        if name in surface_active and not opts.live:
            row.notes = f"{row.notes}; fixture/lab only".strip("; ")
        rows.append(row)

    # helpers (RDAP / registries / analyst)
    if include("helper.rdap"):
        rows.append(await _helper_rdap(opts))
    if include("helper.pypi"):
        rows.append(await _helper_registry("helper.pypi", "pypi", "requests", opts))
    if include("helper.npm"):
        rows.append(await _helper_registry("helper.npm", "npm", "lodash", opts))
    if include("helper.huggingface"):
        rows.append(await _helper_hf(opts))
    if include("helper.kev"):
        rows.append(await _helper_kev(opts))
    if include("helper.epss"):
        rows.append(await _helper_epss(opts))
    if any(include(x) for x in ("helper.analyst-fetch", "helper.analyst-llm", "helper.smtp")):
        for row in await _helper_analyst(opts):
            if include(row.name):
                rows.append(row)

    report = {
        "recorded_at": datetime.now(UTC).isoformat(),
        "options": {
            "tenant": opts.tenant,
            "brand": opts.brand,
            "domains": opts.domains,
            "live": opts.live,
            "record": opts.record,
            "ingest": opts.ingest,
        },
        "rows": [r.as_dict() for r in rows],
    }
    out = opts.output_dir / "report.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    table_path = opts.output_dir / "report.txt"
    table_path.write_text(format_table(rows), encoding="utf-8")
    return rows
