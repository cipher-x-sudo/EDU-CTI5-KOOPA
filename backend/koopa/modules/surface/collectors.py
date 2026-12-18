"""Attack Surface collectors."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select

from koopa.collectors import CollectorContext, NotConfigured, SourceFailed, register
from koopa.core.models.enums import Module
from koopa.core.pipeline.events import RawEvent
from koopa.db import tenant_session
from koopa.modules.surface import service
from koopa.modules.surface.authz import (
    NotAuthorized,
    authorized_targets,
    require_active_auth,
)
from koopa.modules.surface.binaries import run_httpx, run_nuclei, run_subfinder
from koopa.modules.surface.crtsh import CrtshClient
from koopa.modules.surface.email_security import DnspythonResolver, FakeDns, audit_domain
from koopa.modules.surface.epss import EpssClient, FakeEpssClient
from koopa.modules.surface.kev import FakeKevClient, KevClient
from koopa.modules.surface.models import SurfaceHost
from koopa.modules.surface.nuclei_parse import (
    excluded_tags,
    load_nuclei_templates,
    parse_nuclei_line,
)
from koopa.modules.surface.probe import PythonHttpProbe, parse_httpx_json
from koopa.modules.surface.settings import default_nuclei_allowlist, effective_config
from koopa.modules.surface.subdomains import (
    crtsh_queries,
    match_root_domain,
    normalize_fqdn,
    resolve_bootstrap_hosts,
    tenant_domains,
)

log = logging.getLogger("koopa.surface.collectors")


async def _list_hosts(tenant_id, *, stale: bool = False) -> list[SurfaceHost]:
    async with tenant_session(tenant_id) as session:
        q = select(SurfaceHost).where(SurfaceHost.tenant_id == tenant_id)
        if not stale:
            q = q.where(SurfaceHost.stale.is_(False))
        return list((await session.execute(q)).scalars().all())


@register
class SurfaceSubdomainsCollector:
    name = "surface.subdomains"
    module = Module.SURFACE
    schedule = "0 2 * * *"

    def __init__(self) -> None:
        self.notes: list[str] = []
        self.source_ok: bool = False
        self.source_error: str | None = None

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings = effective_config(ctx.config)
        roots = tenant_domains(ctx.assets)
        if not roots:
            log.info("surface.subdomains: no tenant domains, skipping")
            return
        asset_map = service.asset_by_root_from_snapshot(ctx.assets)
        fqdns: list[str] = []
        # Always seed apex + www when they resolve (crt.sh/subfinder may be down).
        bootstrap = await resolve_bootstrap_hosts(roots)
        fqdns.extend(bootstrap.keys())
        if bootstrap:
            self.notes.append("bootstrap hosts: " + ", ".join(sorted(bootstrap.keys())))
        async with tenant_session(ctx.tenant_id) as session:
            hw = await service.get_feed_water(session, ctx.tenant_id, self.name)
            after_id = int(hw) if hw and hw.isdigit() else None
            client = CrtshClient(
                crtsh_queries(roots),
                limit=settings.crtsh_limit,
                timeout=settings.crtsh_timeout,
                after_id=after_id,
                user_agent=settings.user_agent,
                base_url=settings.crtsh_base,
            )
            async for entry in client.entries():
                fqdns.extend(entry.domains)
            if client.high_water_id is not None and client.ok:
                await service.set_feed_water(
                    session, ctx.tenant_id, self.name, str(client.high_water_id)
                )
            if client.ok:
                self.source_ok = True
            else:
                self.source_ok = False
                self.source_error = client.error or "crt.sh source failure"
                self.notes.append(f"crt.sh source failure: {self.source_error}")
            try:
                for root in roots:
                    subs = await run_subfinder(
                        root, passive=settings.subfinder_passive or ctx.config.get("passive", True)
                    )
                    fqdns.extend(subs)
            except FileNotFoundError:
                log.info("subfinder not installed; crt.sh / bootstrap only")
                self.notes.append("subfinder not installed")
            # Free passive DNS sources (HackerTarget, Anubis, Wayback). OTX needs a key — skipped.
            try:
                from koopa.modules.surface.passive_dns import gather_passive_subs

                extra, pnotes = await gather_passive_subs(
                    roots,
                    timeout=float(ctx.config.get("passive_timeout", settings.http_timeout)),
                    user_agent=settings.user_agent,
                )
                fqdns.extend(extra)
                self.notes.extend(pnotes)
                if extra:
                    self.source_ok = True
            except Exception as exc:
                self.notes.append(f"passive_dns: {type(exc).__name__}: {exc}")
                log.warning("passive subdomain sources failed", exc_info=True)
            stats = await service.ingest_subdomains(
                session,
                ctx.tenant_id,
                fqdns,
                roots,
                asset_map,
                source="surface.subdomains",
                addresses_by_fqdn=bootstrap,
                # Avoid marking historical hosts stale when discovery sources failed.
                mark_stale=self.source_ok,
            )
            await session.commit()
        for ev in stats.events:
            yield ev
        if not self.source_ok:
            detail = self.source_error or "; ".join(self.notes) or "crt.sh source failure"
            raise SourceFailed(detail)


@register
class SurfaceHttpProbeCollector:
    name = "surface.http-probe"
    module = Module.SURFACE
    schedule = "30 3 * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings = effective_config(ctx.config)
        try:
            authorized = require_active_auth(ctx.assets, operation="http-probe")
        except NotAuthorized as exc:
            log.info("surface.http-probe skipped: %s", exc)
            return
        if ctx.config.get("jsonl_path"):
            lines = Path(ctx.config["jsonl_path"]).read_text(encoding="utf-8").splitlines()
        else:
            hosts = await _list_hosts(ctx.tenant_id)
            targets = authorized_targets(
                hosts, authorized, scheme="https", max_hosts=settings.max_hosts_per_run
            )
            if not targets:
                log.info("surface.http-probe: no in-scope authorised hosts")
                return
            # Go httpx silently drops private RFC1918 targets; use Python when lab allow is on.
            use_python = settings.allow_private_targets
            lines = []
            if not use_python:
                try:
                    lines = await run_httpx(targets, rate_limit=settings.httpx_rate_limit)
                except FileNotFoundError:
                    use_python = True
            if use_python:
                probe = PythonHttpProbe(
                    timeout=settings.http_timeout,
                    user_agent=settings.user_agent,
                    allow_private=settings.allow_private_targets,
                )
                lines = []
                for url in targets:
                    try:
                        res = await probe.probe(url)
                        lines.append(
                            json.dumps(
                                {
                                    "url": res.url,
                                    "host": res.host,
                                    "status_code": res.status_code,
                                    "title": res.title,
                                    "webserver": res.server,
                                }
                            )
                        )
                    except Exception:
                        log.warning("python probe failed for %s", url, exc_info=True)
        events: list[RawEvent] = []
        async with tenant_session(ctx.tenant_id) as session:
            for line in lines:
                parsed = parse_httpx_json(line)
                if not parsed:
                    continue
                fqdn = normalize_fqdn(parsed.host)
                host = (
                    await session.execute(
                        select(SurfaceHost).where(
                            SurfaceHost.tenant_id == ctx.tenant_id, SurfaceHost.fqdn == fqdn
                        )
                    )
                ).scalar_one_or_none()
                if host is None:
                    continue
                events.extend(await service.ingest_probe(session, ctx.tenant_id, host, parsed))
            await session.commit()
        for ev in events:
            yield ev


@register
class SurfaceVulnScanCollector:
    name = "surface.vuln-scan"
    module = Module.SURFACE
    schedule = "0 4 * * 0"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings = effective_config(ctx.config)
        try:
            authorized = require_active_auth(ctx.assets, operation="vuln-scan")
        except NotAuthorized as exc:
            log.info("surface.vuln-scan skipped: %s", exc)
            return
        banned = excluded_tags(settings.nuclei_excluded_tags)
        allow_path = ctx.config.get("nuclei_allowlist") or settings.nuclei_allowlist_path
        if not allow_path:
            allow_path = str(default_nuclei_allowlist())
        if not Path(allow_path).is_file():
            raise NotConfigured("surface.vuln-scan: nuclei allowlist file missing")
        templates = load_nuclei_templates(allow_path, banned)
        if not templates:
            raise NotConfigured(
                "surface.vuln-scan: empty nuclei allowlist (refusing all-templates fallback)"
            )
        if ctx.config.get("jsonl_path"):
            raw_lines = Path(ctx.config["jsonl_path"]).read_text(encoding="utf-8").splitlines()
        else:
            hosts = await _list_hosts(ctx.tenant_id)
            urls = authorized_targets(
                hosts, authorized, scheme="https", max_hosts=settings.max_hosts_per_run
            )
            if not urls:
                log.info("surface.vuln-scan: no in-scope authorised hosts")
                return
            try:
                raw_lines = await run_nuclei(
                    urls,
                    templates=templates,
                    excluded_tags=sorted(banned),
                )
            except FileNotFoundError as exc:
                raise NotConfigured(
                    "surface.vuln-scan needs nuclei binary or config.jsonl_path fixture"
                ) from exc
            except ValueError as exc:
                raise NotConfigured(str(exc)) from exc
        kev = (
            FakeKevClient(ctx.config.get("kev_cves"))
            if ctx.config.get("fake")
            else KevClient(settings)
        )
        catalog = await kev.fetch()
        events: list[RawEvent] = []
        cves_needed: list[str] = []
        parsed_rows: list[tuple[SurfaceHost, Any]] = []
        async with tenant_session(ctx.tenant_id) as session:
            await service.purge_non_actionable_info_vuln_exposures(session, ctx.tenant_id)
            for line in raw_lines:
                finding = parse_nuclei_line(line, banned_tags=banned)
                if not finding:
                    continue
                fqdn = normalize_fqdn(finding.host.split("/")[0].split(":")[0])
                host = (
                    await session.execute(
                        select(SurfaceHost).where(
                            SurfaceHost.tenant_id == ctx.tenant_id, SurfaceHost.fqdn == fqdn
                        )
                    )
                ).scalar_one_or_none()
                if host is None:
                    continue
                cve = finding.cve_ids[0] if finding.cve_ids else None
                if cve:
                    cves_needed.append(cve)
                parsed_rows.append((host, finding))
            epss_client = (
                FakeEpssClient(ctx.config.get("epss_scores"))
                if ctx.config.get("fake")
                else EpssClient(settings)
            )
            scores = await epss_client.lookup(cves_needed)
            for host, finding in parsed_rows:
                cve = finding.cve_ids[0] if finding.cve_ids else None
                ev = await service.ingest_nuclei(
                    session,
                    ctx.tenant_id,
                    host,
                    finding,
                    in_kev=bool(cve and catalog.in_kev(cve)),
                    epss=scores.get(cve) if cve else None,
                )
                if ev:
                    events.append(ev)
            await session.commit()
        for ev in events:
            yield ev


@register
class SurfaceEmailSecurityCollector:
    name = "surface.email-security"
    module = Module.SURFACE
    schedule = "0 6 * * 1"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        roots = tenant_domains(ctx.assets)
        if not roots:
            log.info("surface.email-security: no tenant domains")
            return
        resolver = FakeDns(ctx.config.get("dns")) if ctx.config.get("fake") else DnspythonResolver()
        asset_map = service.asset_by_root_from_snapshot(ctx.assets)
        events: list[RawEvent] = []
        async with tenant_session(ctx.tenant_id) as session:
            for domain in roots:
                audit = audit_domain(domain, resolver)
                events.extend(
                    await service.ingest_email_audit(
                        session, ctx.tenant_id, audit, asset_map.get(domain)
                    )
                )
            await session.commit()
        for ev in events:
            yield ev


@register
class SurfaceTlsCertCollector:
    name = "surface.tls-cert"
    module = Module.SURFACE
    schedule = "15 5 * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings = effective_config(ctx.config)
        roots = tenant_domains(ctx.assets)
        if not roots:
            return
        asset_map = service.asset_by_root_from_snapshot(ctx.assets)
        events: list[RawEvent] = []
        async with tenant_session(ctx.tenant_id) as session:
            client = CrtshClient(
                crtsh_queries(roots),
                limit=min(50, settings.crtsh_limit),
                user_agent=settings.user_agent,
            )
            async for entry in client.entries():
                if entry.not_after is None:
                    continue
                days = (entry.not_after - datetime.now(UTC)).days
                if days > max(settings.cert_warn_days):
                    continue
                for name in entry.domains:
                    fqdn = normalize_fqdn(name)
                    root = match_root_domain(fqdn, roots) or roots[0]
                    host, _ = await service.upsert_host(
                        session,
                        ctx.tenant_id,
                        fqdn,
                        root,
                        matched_asset_id=asset_map.get(root),
                        sources=["crt.sh"],
                    )
                    _, ev = await service.store_exposure(
                        session,
                        ctx.tenant_id,
                        category="certificate-issue",
                        source="surface.tls-cert",
                        title=f"Certificate expiry: {fqdn}",
                        detail=f"expires in {days} days",
                        dedupe_key=f"ct:{fqdn}:{entry.fingerprint}",
                        host_id=host.id,
                        signals={"expired_cert": days < 0},
                        evidence={
                            "issuer": entry.issuer,
                            "not_after": entry.not_after.isoformat(),
                        },
                        matched_asset_id=host.matched_asset_id,
                    )
                    if ev:
                        events.append(ev)
            await session.commit()
        for ev in events:
            yield ev
