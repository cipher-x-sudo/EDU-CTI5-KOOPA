"""Exposure collectors: lookalike domains (permutations + DNS, CT logs) and phishing pages."""

import asyncio
import logging
import uuid
from collections.abc import AsyncIterator, Iterable
from typing import Any

from sqlalchemy import select

from koopa.collectors import CollectorContext, register
from koopa.config import get_settings
from koopa.core.models import Entity, Finding
from koopa.core.models.enums import EntityType, FindingStatus, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent, RelationIn
from koopa.core.pipeline.matcher import AssetMatcher
from koopa.core.pipeline.normalize import InvalidObservable, normalize
from koopa.db import tenant_session
from koopa.modules.exposure.assets import (
    brand_terms,
    build_matcher,
    official_domains,
    owned_domains,
    registered_domain,
)
from koopa.modules.exposure.ct import (
    BrandFilter,
    CertstreamSource,
    CrtshSource,
    CTEntry,
    CTSource,
    LRUSet,
)
from koopa.modules.exposure.page import (
    OfficialProfile,
    PageAnalysis,
    PageAnalyzer,
    PageFetcher,
    build_fetcher,
)
from koopa.modules.exposure.permutations import (
    FUZZERS,
    Permutation,
    PermutationConfig,
    generate,
)
from koopa.modules.exposure.resolver import DnsResult, Resolver, build_resolver, resolve_many
from koopa.modules.exposure.settings import effective_config

log = logging.getLogger("koopa.exposure")

# How sure we are that a registered candidate of this type was made to imitate the brand.
PERMUTATION_CONFIDENCE: dict[str, float] = {
    "homoglyph": 0.90,
    "dictionary": 0.85,
    "hyphenation": 0.85,
    "transposition": 0.85,
    "omission": 0.80,
    "replacement": 0.80,
    "insertion": 0.80,
    "repetition": 0.80,
    "subdomain": 0.80,
    "vowel-swap": 0.75,
    "tld-swap": 0.70,
    "addition": 0.70,
    "bitsquatting": 0.60,
}


def permutation_config(cfg: dict[str, Any], exclude: Iterable[str] = ()) -> PermutationConfig:
    return PermutationConfig(
        max_candidates=int(cfg.get("max_candidates", 2000)),
        tlds=tuple(cfg.get("tlds") or ()),
        dictionary=tuple(cfg.get("dictionary") or ()),
        fuzzers=tuple(cfg.get("fuzzers") or FUZZERS),
        exclude=frozenset(exclude),
    )


def _local_matcher(assets: list[dict[str, Any]]) -> AssetMatcher:
    return build_matcher(assets, get_settings().domain_similarity_threshold)


# ---------------------------------------------------------------- typosquat


@register
class TyposquatCollector:
    """Generate permutations of every official domain, resolve them, report registered ones.

    Config: ``domains`` (restrict to these), ``max_candidates``, ``tlds``, ``dictionary``,
    ``fuzzers``, ``exclude_domains``, ``dns_nameservers``, ``dns_timeout``, ``dns_concurrency``.
    """

    name = "exposure.typosquat"
    module = Module.BRAND
    schedule = "17 3 * * *"  # daily

    def __init__(self, resolver: Resolver | None = None):
        self.resolver = resolver
        self.stats: dict[str, int] = {"domains": 0, "candidates": 0, "registered": 0, "events": 0}

    def targets(self, ctx: CollectorContext, cfg: dict[str, Any]) -> list[dict[str, Any]]:
        official = official_domains(ctx.assets)
        wanted = cfg.get("domains")
        if not wanted:
            return official
        by_reg = {a["registered"]: a for a in official}
        out = []
        for d in wanted:
            reg = registered_domain(str(d))
            if reg:
                out.append(by_reg.get(reg) or {"id": None, "value": reg, "registered": reg})
        return out

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        cfg = effective_config(ctx.config)
        resolver = self.resolver or build_resolver(cfg)
        matcher = _local_matcher(ctx.assets)
        exclude = owned_domains(ctx.assets) | {
            r for d in cfg.get("exclude_domains") or [] if (r := registered_domain(str(d)))
        }
        perm_cfg = permutation_config(cfg, exclude)
        concurrency = int(cfg.get("dns_concurrency", 50))
        done: set[str] = set()

        for target in self.targets(ctx, cfg):
            try:
                perms = generate(target["registered"], perm_cfg)
            except ValueError as exc:
                log.warning("skipping %s: %s", target["registered"], exc)
                continue
            # a candidate shared by two official domains is checked once (for the first)
            by_domain = {p.domain: p for p in perms if p.domain not in done}
            done.update(by_domain)
            self.stats["domains"] += 1
            self.stats["candidates"] += len(by_domain)
            async for res in resolve_many(resolver, by_domain, concurrency):
                if not res.registered or res.domain not in by_domain:
                    continue
                event = lookalike_event(self.name, target, by_domain[res.domain], res, matcher)
                if event is None:
                    continue
                self.stats["registered"] += 1
                self.stats["events"] += 1
                yield event


def lookalike_event(
    source: str,
    target: dict[str, Any],
    perm: Permutation,
    dns: DnsResult,
    matcher: AssetMatcher,
) -> RawEvent | None:
    """RawEvent for a registered permutation; ``None`` if it is an official domain."""
    try:
        _, _, attrs = normalize(EntityType.DOMAIN, perm.domain)
    except InvalidObservable:
        return None
    m = matcher.match(EntityType.DOMAIN, perm.domain, attrs)
    if m is not None and m.is_official:
        return None
    asset_id = None
    if m is None and target.get("id"):
        # the core matcher cannot see it (e.g. a short brand); we know which asset it imitates
        asset_id = uuid.UUID(str(target["id"]))

    observables = [
        ObservableIn(
            type=EntityType.DOMAIN,
            value=perm.domain,
            attributes={"permutation": perm.kind, "original_domain": target["registered"]},
        )
    ]
    relations = []
    for t, values in ((EntityType.IPV4, dns.a), (EntityType.IPV6, dns.aaaa)):
        for ip in values[:20]:
            observables.append(ObservableIn(type=t, value=ip))
            relations.append(RelationIn(source=0, target=len(observables) - 1, type="resolves-to"))

    signals: dict[str, Any] = {}
    if dns.live:
        signals["live"] = True
    if dns.mx:
        signals["mx_configured"] = True
    if dns.parked:
        signals["parked"] = True
    shown = perm.unicode or perm.domain
    return RawEvent(
        source=source,
        module=Module.BRAND,
        category="lookalike-domain",
        title=f"Lookalike domain {shown} ({perm.kind} of {target['registered']})",
        description=(
            f"{shown} is a registered {perm.kind} permutation of the official domain "
            f"{target['registered']}."
        ),
        observables=observables,
        relations=relations,
        evidence={
            "permutation": {
                "type": perm.kind,
                "original_domain": target["registered"],
                "unicode": perm.unicode,
            },
            "dns": dns.records(),
        },
        signals=signals,
        confidence=PERMUTATION_CONFIDENCE.get(perm.kind, 0.75),
        asset_id=asset_id,
    )


# ---------------------------------------------------------------- certificate transparency


@register
class CTStreamCollector:
    """Watch Certificate Transparency for new certificates on brand lookalike names.

    Config: ``certstream_url``, ``ct_min_score``, ``ct_dedupe_size``,
    ``ct_backend`` (``certstream`` default, or ``crtsh`` for passive crt.sh search),
    ``ct_max_events`` (stop after N matching events; useful for verify runs),
    ``crtsh_queries``, ``crtsh_limit``, ``certstream_max_reconnects``.
    """

    name = "exposure.ct-stream"
    module = Module.BRAND
    schedule = None  # streaming

    def __init__(self, source: CTSource | None = None):
        self.source = source
        self.stats: dict[str, int] = {"certificates": 0, "names": 0, "events": 0}
        self.notes: list[str] = []

    def _default_source(self, cfg: dict[str, Any], ctx: CollectorContext) -> CTSource:
        backend = str(cfg.get("ct_backend") or "certstream").lower()
        if backend == "crtsh":
            queries = list(cfg.get("crtsh_queries") or [])
            if not queries:
                queries = [f"%.{a['registered']}" for a in official_domains(ctx.assets)]
                queries += [t for t in brand_terms(ctx.assets) if len(t) >= 3][:3]
            return CrtshSource(
                queries,
                limit=int(cfg.get("crtsh_limit", cfg.get("ct_max_events", 50) or 50)),
            )
        max_reconnects = cfg.get("certstream_max_reconnects")
        return CertstreamSource(
            str(cfg["certstream_url"]),
            max_reconnects=int(max_reconnects) if max_reconnects is not None else None,
            open_timeout=float(cfg.get("certstream_open_timeout", 15.0)),
        )

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        cfg = effective_config(ctx.config)
        filt = BrandFilter(
            _local_matcher(ctx.assets),
            brand_terms(ctx.assets),
            float(cfg.get("ct_min_score", 0.8)),
        )
        if filt.empty:
            log.info("tenant %s has no brand terms; CT stream not started", ctx.tenant_id)
            return
        owned = owned_domains(ctx.assets)
        backend = str(cfg.get("ct_backend") or "certstream").lower()
        source = self.source or self._default_source(cfg, ctx)
        self.notes.append(f"ct_backend={backend}")

        seen = LRUSet(int(cfg.get("ct_dedupe_size", 100_000)))
        max_events = cfg.get("ct_max_events")
        max_n = int(max_events) if max_events is not None else None
        async for entry in source.entries():
            self.stats["certificates"] += 1
            for name in dict.fromkeys(entry.domains[:500]):
                self.stats["names"] += 1
                hit = filt.check(name)
                if hit is None:
                    continue
                host, match = hit
                if registered_domain(host) in owned or not seen.add(host):
                    continue
                self.stats["events"] += 1
                yield ct_event(self.name, host, entry, match.as_dict())
                if max_n is not None and self.stats["events"] >= max_n:
                    return


def ct_event(source: str, host: str, entry: CTEntry, match: dict[str, Any]) -> RawEvent:
    cert_attrs = {
        k: v
        for k, v in {
            "issuer": entry.issuer,
            "not_before": entry.not_before.isoformat() if entry.not_before else None,
            "not_after": entry.not_after.isoformat() if entry.not_after else None,
        }.items()
        if v
    }
    signals: dict[str, Any] = {"valid_tls": True}
    if entry.not_before:
        signals["created_at"] = entry.not_before.isoformat()  # freshness of the lookalike
    observables = [ObservableIn(type=EntityType.DOMAIN, value=host)]
    relations = []
    try:
        normalize(EntityType.CERT, entry.fingerprint)
        observables.append(
            ObservableIn(type=EntityType.CERT, value=entry.fingerprint, attributes=cert_attrs)
        )
        relations.append(RelationIn(source=1, target=0, type="x-koopa-certificate-for", weight=0.9))
    except InvalidObservable:
        pass
    extra: dict[str, Any] = {}
    if entry.seen or entry.not_before:
        extra["observed_at"] = entry.seen or entry.not_before
    return RawEvent(
        source=source,
        module=Module.BRAND,
        category="lookalike-domain",
        title=f"New TLS certificate for lookalike domain {host}",
        observables=observables,
        relations=relations,
        evidence={
            "ct": {
                "fingerprint": entry.fingerprint,
                "issuer": entry.issuer,
                "not_before": cert_attrs.get("not_before"),
                "not_after": cert_attrs.get("not_after"),
                "log": entry.log,
                "all_domains": entry.domains[:50],
            },
            "ct_match": match,
        },
        signals=signals,
        confidence=0.85,
        **extra,
    )


# ---------------------------------------------------------------- page check


@register
class PageCheckCollector:
    """Fetch candidate lookalike sites and report the ones that phish.

    Candidates: config ``urls`` / ``domains``, otherwise the tenant's open
    ``lookalike-domain`` findings (highest risk first, at most ``page_max_findings``).
    Config: ``official_favicon_hashes``, ``fetch_official``, ``page_concurrency``,
    ``http_timeout``, ``http_max_bytes``, ``http_user_agent``, ``http_allow_private``.
    """

    name = "exposure.page-check"
    module = Module.BRAND
    schedule = "47 */6 * * *"  # every 6 hours

    def __init__(self, fetcher: PageFetcher | None = None):
        self.fetcher = fetcher
        self.stats: dict[str, int] = {"candidates": 0, "live": 0, "phishing": 0}

    @staticmethod
    async def open_lookalikes(tenant_id: uuid.UUID, limit: int) -> list[str]:
        open_states = [FindingStatus.NEW, FindingStatus.TRIAGED, FindingStatus.IN_PROGRESS]
        async with tenant_session(tenant_id) as s:
            rows = await s.execute(
                select(Entity.value)
                .join(Finding, Finding.primary_entity_id == Entity.id)
                .where(
                    Finding.category == "lookalike-domain",
                    Finding.status.in_([x.value for x in open_states]),
                    Entity.type == EntityType.DOMAIN.value,
                )
                .order_by(Finding.risk_score.desc(), Finding.last_seen.desc())
                .limit(limit)
            )
            return list(dict.fromkeys(rows.scalars().all()))

    async def candidates(self, ctx: CollectorContext, cfg: dict[str, Any]) -> list[str]:
        given = [*(cfg.get("urls") or []), *(cfg.get("domains") or [])]
        if given:
            return [str(x) for x in given]
        return await self.open_lookalikes(ctx.tenant_id, int(cfg.get("page_max_findings", 200)))

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        cfg = effective_config(ctx.config)
        analyzer = await build_analyzer(self.fetcher or build_fetcher(cfg), ctx.assets, cfg)
        owned = owned_domains(ctx.assets)
        cands = [
            c
            for c in dict.fromkeys(await self.candidates(ctx, cfg))
            if registered_domain(_host_of(c)) not in owned
        ]
        self.stats["candidates"] += len(cands)
        sem = asyncio.Semaphore(max(1, int(cfg.get("page_concurrency", 10))))

        async def check(c: str) -> PageAnalysis:
            async with sem:
                return await analyze_candidate(analyzer, c)

        batch_size = 50
        for i in range(0, len(cands), batch_size):
            batch = cands[i : i + batch_size]
            for cand, res in zip(
                batch, await asyncio.gather(*(check(c) for c in batch)), strict=True
            ):
                if res.live:
                    self.stats["live"] += 1
                if res.is_phishing:
                    self.stats["phishing"] += 1
                    yield phishing_event(self.name, res, cand)


def _host_of(candidate: str) -> str:
    c = candidate.strip()
    if "://" in c:
        c = c.split("://", 1)[1]
    return c.split("/", 1)[0].split(":", 1)[0]


def candidate_urls(candidate: str) -> list[str]:
    c = candidate.strip()
    if "://" in c:
        return [c]
    if "/" in c:
        return [f"https://{c}", f"http://{c}"]
    return [f"https://{c}/", f"http://{c}/"]


async def analyze_candidate(analyzer: PageAnalyzer, candidate: str) -> PageAnalysis:
    """Try https then http; return the first analysis that reached the site."""
    last: PageAnalysis | None = None
    for url in candidate_urls(candidate):
        last = await analyzer.analyze(url)
        if last.live:
            return last
    assert last is not None
    return last


async def build_analyzer(
    fetcher: PageFetcher, assets: list[dict[str, Any]], cfg: dict[str, Any]
) -> PageAnalyzer:
    """Page analyser primed with the tenant's brand terms and official-site fingerprints."""
    official = official_domains(assets)
    profile = OfficialProfile(
        favicon_hashes={int(h) for h in cfg.get("official_favicon_hashes") or []}
    )
    analyzer = PageAnalyzer(
        fetcher,
        brand_terms(assets),
        profile,
        official_domains=owned_domains(assets),
    )
    if cfg.get("fetch_official", True) and official:
        urls = [f"https://{str(a['value']).strip().lower()}/" for a in official[:5]]
        await analyzer.profile_official(urls)
    return analyzer


def phishing_event(source: str, res: PageAnalysis, candidate: str | None = None) -> RawEvent:
    final = res.final_url or res.url
    observables = [ObservableIn(type=EntityType.URL, value=final)]
    relations = []
    if res.url != final:
        observables.append(ObservableIn(type=EntityType.URL, value=res.url))
        relations.append(RelationIn(source=1, target=0, type="x-koopa-redirects-to", weight=0.8))
    why = ", ".join(res.indicators) or "phishing heuristics"
    return RawEvent(
        source=source,
        module=Module.BRAND,
        category="phishing-site",
        title=f"Phishing site: {final}",
        description=f"Page analysis flagged {final} ({why}).",
        observables=observables,
        relations=relations,
        evidence={"page": res.evidence(), **({"candidate": candidate} if candidate else {})},
        signals=res.signals(),
        confidence=res.confidence,
    )
