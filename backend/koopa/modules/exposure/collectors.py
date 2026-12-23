"""Exposure collectors: lookalike domains (permutations + DNS, CT logs) and phishing pages."""

import asyncio
import contextlib
import logging
import re
import uuid
from collections.abc import AsyncIterator, Iterable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from koopa.bus import get_redis
from koopa.collectors import CollectorContext, NotConfigured, SourceFailed, register
from koopa.config import get_settings
from koopa.core.models import CollectorSchedule, Entity, Finding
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
    cache_certstream_unreachable,
    certstream_failure_cached,
    probe_certstream,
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
        title=f"Lookalike domain {shown} ({perm.kind} permutation of {target['registered']})",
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

CRTSH_STATE_KEY = "crtsh_state"  # stored on collector_schedules.config


async def load_crtsh_state(tenant_id: uuid.UUID, collector_name: str) -> dict[str, Any]:
    async with tenant_session(tenant_id) as s:
        row = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == collector_name)
            )
        ).scalar_one_or_none()
    if row is None:
        return {}
    state = (row.config or {}).get(CRTSH_STATE_KEY) or {}
    return dict(state) if isinstance(state, dict) else {}


async def save_crtsh_state(
    tenant_id: uuid.UUID, collector_name: str, state: dict[str, Any]
) -> None:
    async with tenant_session(tenant_id) as s:
        row = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == collector_name)
            )
        ).scalar_one_or_none()
        if row is None:
            return
        cfg = dict(row.config or {})
        cfg[CRTSH_STATE_KEY] = state
        row.config = cfg


@register
class CTStreamCollector:
    """Watch Certificate Transparency for brand lookalike names.

    Default ``ct_backend=auto``: probe the certstream websocket (``KOOPA_CT_CERTSTREAM_URL``
    / ``certstream_url``); on failure poll crt.sh incrementally from the tenant high-water
    mark. Scheduled every 2 hours so crt.sh polling runs without a long-lived stream process.

    Config: ``ct_backend`` (``auto`` | ``certstream`` | ``crtsh``), ``certstream_url``,
    ``certstream_open_timeout``, ``certstream_listen_seconds``, ``ct_min_score``,
    ``ct_dedupe_size``, ``ct_max_events``, ``crtsh_queries``, ``crtsh_limit``,
    ``ct_max_run_seconds`` (wall-clock cap for probe + consume; default 60).
    """

    name = "exposure.ct-stream"
    module = Module.BRAND
    schedule = "23 */2 * * *"  # every 2h — auto falls back to crt.sh poll

    def __init__(self, source: CTSource | None = None):
        self.source = source
        self.stats: dict[str, int] = {"certificates": 0, "names": 0, "events": 0}
        self.notes: list[str] = []
        self.source_ok: bool = False
        self.source_error: str | None = None
        self._certstream_probe_error: str | None = None

    def _crtsh_queries(self, cfg: dict[str, Any], ctx: CollectorContext) -> list[str]:
        queries = list(cfg.get("crtsh_queries") or [])
        if queries:
            return queries
        queries = [f"%.{a['registered']}" for a in official_domains(ctx.assets)]
        queries += [t for t in brand_terms(ctx.assets) if len(t) >= 3][:3]
        return queries

    def _crtsh_source(
        self,
        cfg: dict[str, Any],
        ctx: CollectorContext,
        after_id: int | None,
        *,
        timeout: float | None = None,
    ) -> CrtshSource:
        base = float(cfg.get("crtsh_timeout", 20.0))
        return CrtshSource(
            self._crtsh_queries(cfg, ctx),
            limit=int(cfg.get("crtsh_limit", cfg.get("ct_max_events", 50) or 50)),
            timeout=base if timeout is None else max(0.1, min(base, timeout)),
            after_id=after_id,
        )

    def _certstream_source(
        self, cfg: dict[str, Any], *, remaining: float | None = None
    ) -> CertstreamSource:
        max_reconnects = cfg.get("certstream_max_reconnects", 0)
        listen = cfg.get("certstream_listen_seconds")
        listen_s = float(listen) if listen is not None else 90.0
        open_timeout = float(cfg.get("certstream_open_timeout", 8.0))
        if remaining is not None:
            listen_s = max(0.1, min(listen_s, remaining))
            open_timeout = max(0.1, min(open_timeout, remaining))
        return CertstreamSource(
            str(cfg["certstream_url"]),
            max_reconnects=int(max_reconnects) if max_reconnects is not None else None,
            open_timeout=open_timeout,
            listen_seconds=listen_s,
        )

    async def _resolve_source(
        self,
        cfg: dict[str, Any],
        ctx: CollectorContext,
        *,
        remaining: float,
    ) -> tuple[CTSource, str]:
        """Pick a live source. Raises ``NotConfigured`` when nothing works."""
        if self.source is not None:
            self.source_ok = True
            return self.source, "injected"
        backend = str(cfg.get("ct_backend") or "auto").lower()
        state = await load_crtsh_state(ctx.tenant_id, self.name)
        after_id = state.get("last_id")
        try:
            after_id = int(after_id) if after_id is not None else None
        except (TypeError, ValueError):
            after_id = None

        if remaining <= 0:
            raise SourceFailed("ct-stream timeout before source resolve")

        if backend == "crtsh":
            src = self._crtsh_source(cfg, ctx, after_id, timeout=remaining)
            return src, "crtsh"

        if backend == "certstream":
            return self._certstream_source(cfg, remaining=remaining), "certstream"

        # auto: probe certstream, else crt.sh (probe skipped when recent failure cached)
        redis = get_redis()
        if await certstream_failure_cached(redis):
            self.notes.append("ct_backend=auto→crtsh (certstream_down cached)")
            return self._crtsh_source(cfg, ctx, after_id, timeout=remaining), "crtsh"
        url = str(cfg.get("certstream_url") or "")
        open_timeout = min(float(cfg.get("certstream_open_timeout", 8.0)), remaining)
        probe_err = await probe_certstream(url, open_timeout=max(0.1, open_timeout))
        remaining_after = remaining - open_timeout  # upper bound; probe may finish early
        # Recompute from caller after return; here we only need enough budget for crt.sh.
        if probe_err is None:
            self.notes.append("ct_backend=auto→certstream")
            return self._certstream_source(cfg, remaining=remaining), "certstream"
        self._certstream_probe_error = probe_err
        await cache_certstream_unreachable(redis)
        self.notes.append(f"ct_backend=auto→crtsh (certstream: {probe_err})")
        budget = max(0.1, remaining_after) if remaining_after > 0 else remaining
        return self._crtsh_source(cfg, ctx, after_id, timeout=budget), "crtsh"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        cfg = effective_config(ctx.config)
        filt = BrandFilter(
            _local_matcher(ctx.assets),
            brand_terms(ctx.assets),
            float(cfg.get("ct_min_score", 0.8)),
        )
        if filt.empty:
            log.info("tenant %s has no brand terms; CT stream not started", ctx.tenant_id)
            self.source_ok = True  # nothing to query; not a source failure
            return
        max_run = float(cfg.get("ct_max_run_seconds", 60.0))
        # Hard wall clock: soft remaining() checks miss hangs inside source.entries().
        try:
            async with asyncio.timeout(max(0.1, max_run) + 5):
                async for event in self._run_bounded(ctx, cfg, filt, max_run):
                    yield event
        except TimeoutError:
            msg = f"ct-stream timeout after {int(max_run)}s"
            self.source_ok = False
            self.source_error = msg
            self.notes.append(msg)
            raise SourceFailed(msg) from None

    async def _run_bounded(
        self,
        ctx: CollectorContext,
        cfg: dict[str, Any],
        filt: BrandFilter,
        max_run: float,
    ) -> AsyncIterator[RawEvent]:
        owned = owned_domains(ctx.assets)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.1, max_run)

        def remaining() -> float:
            return deadline - loop.time()

        source, backend = await self._resolve_source(cfg, ctx, remaining=remaining())
        self.notes.append(f"ct_backend={backend}")
        # Cap certstream listen / crt.sh HTTP after resolve spent probe time.
        if isinstance(source, CertstreamSource) and remaining() > 0:
            source.listen_seconds = max(0.1, min(source.listen_seconds or 90.0, remaining()))
        if isinstance(source, CrtshSource) and remaining() > 0:
            source.timeout = max(0.1, min(source.timeout, remaining()))

        seen = LRUSet(int(cfg.get("ct_dedupe_size", 100_000)))
        max_events = cfg.get("ct_max_events")
        max_n = int(max_events) if max_events is not None else None
        timed_out = False
        try:
            async for entry in source.entries():
                if remaining() <= 0:
                    timed_out = True
                    break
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
                        break
                if max_n is not None and self.stats["events"] >= max_n:
                    break
                if remaining() <= 0:
                    timed_out = True
                    break
        except TimeoutError:
            timed_out = True

        if timed_out and backend == "certstream" and self.stats["certificates"]:
            # A live stream never ends on its own: reaching the listen window is a normal finish.
            timed_out = False
            self.notes.append(
                f"certstream: listened {int(max_run)}s, {self.stats['certificates']} certificates"
            )
        if timed_out:
            label = backend if backend != "injected" else "ct-stream"
            msg = f"{label} timeout after {int(max_run)}s"
            self.source_ok = False
            self.source_error = msg
            self.notes.append(msg)
            raise SourceFailed(msg)

        # Record source health + incremental high-water for crt.sh.
        if isinstance(source, CrtshSource):
            self.source_ok = bool(source.ok)
            self.source_error = source.error
            self.stats["crtsh_rows_seen"] = source.rows_seen
            self.stats["crtsh_rows_new"] = source.rows_new
            if source.high_water_id is not None and source.ok:
                await save_crtsh_state(
                    ctx.tenant_id,
                    self.name,
                    {
                        "last_id": source.high_water_id,
                        "updated_at": datetime.now(UTC).isoformat(),
                    },
                )
            if not source.ok:
                crt_err = source.error or "no usable response"
                if self._certstream_probe_error:
                    raise NotConfigured(
                        "CT unavailable: "
                        f"certstream failed ({self._certstream_probe_error}); "
                        f"crt.sh failed ({crt_err})"
                    )
                raise NotConfigured(f"CT unavailable: crt.sh failed ({crt_err})")
        elif isinstance(source, CertstreamSource):
            self.source_ok = bool(source.connected)
            self.source_error = source.error
            if (
                not source.connected
                and str(cfg.get("ct_backend") or "auto").lower() == "certstream"
            ):
                raise NotConfigured(
                    f"CT unavailable: certstream failed ({source.error or 'not connected'})"
                )
        else:
            self.source_ok = True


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


# ---------------------------------------------------------------- phishing URL feeds


@register
class PhishFeedsCollector:
    """Match community phishing feeds against tenant brands.

    Feeds: OpenPhish, phishdestroy/destroylist, Phishing.Database, and optional URLhaus
    (needs ``urlhaus_auth_key`` or env ``KOOPA_URLHAUS_AUTH_KEY``). Config: ``phish_feeds``
    list, ``http_timeout``, ``http_user_agent``. Category: ``phishing-url``.
    """

    name = "exposure.phish-feeds"
    module = Module.BRAND
    schedule = "17 */3 * * *"
    FEED_LABELS = ("openphish: ", "destroylist: ", "phishing-database: ", "urlhaus: ")

    def __init__(self) -> None:
        self.notes: list[str] = []
        self.stats: dict[str, int] = {"hits": 0}
        self.source_ok: bool = False
        self.source_error: str | None = None

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        from koopa.modules.exposure.phish_feeds import collect_phish_hits

        cfg = effective_config(ctx.config)
        hits, notes = await collect_phish_hits(
            ctx.assets,
            timeout=float(cfg.get("http_timeout", 20.0)),
            user_agent=str(
                cfg.get(
                    "http_user_agent",
                    "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)",
                )
            ),
            config=cfg,
        )
        self.notes = notes
        answered = [n for n in notes if n.startswith(self.FEED_LABELS) and "skipped" not in n]
        if not answered:
            self.source_ok = False
            self.source_error = (
                "; ".join(n for n in notes if not n.startswith("urlhaus: skipped"))
                or "no phishing feed answered"
            )
            raise SourceFailed(self.source_error)
        self.source_ok = True
        for hit in hits:
            self.stats["hits"] += 1
            if hit.kind == "domain":
                observables = [ObservableIn(type=EntityType.DOMAIN, value=hit.host)]
                title = f"Phishing domain feed hit: {hit.entry}"
            else:
                observables = [ObservableIn(type=EntityType.URL, value=hit.entry)]
                if hit.host:
                    observables.append(ObservableIn(type=EntityType.DOMAIN, value=hit.host))
                title = f"Phishing URL feed hit: {hit.entry}"
            yield RawEvent(
                source=self.name,
                module=Module.BRAND,
                category="phishing-url",
                title=title,
                description=(
                    f"{hit.source} listed {hit.entry} matching brand term(s) "
                    f"{', '.join(hit.matched_terms)}."
                ),
                observables=observables,
                evidence={
                    "feed": hit.source,
                    "kind": hit.kind,
                    "matched_terms": hit.matched_terms,
                    "host": hit.host,
                },
                signals={"phishing_feed": True, "feed": hit.source},
                confidence=0.75,
            )


# ---------------------------------------------------------------- social impersonation


@register
class SocialImpersonationCollector:
    """Find accounts using the brand name on social sites via the maigret CLI.

    Config: ``maigret_path``, ``maigret_top_sites``, ``maigret_timeout``,
    ``maigret_run_timeout``, ``usernames`` (extra handles). Category:
    ``social-impersonation``. Candidates only: verify ownership.
    """

    name = "exposure.social-impersonation"
    module = Module.BRAND
    schedule = "20 5 * * *"

    def __init__(self, runner: Any | None = None) -> None:
        self.runner = runner
        self.notes: list[str] = []
        self.stats: dict[str, int] = {"usernames": 0, "profiles": 0}
        self.source_ok: bool = False
        self.source_error: str | None = None

    @staticmethod
    def candidate_usernames(
        assets: list[dict[str, Any]], extra: list[str], *, min_length: int = 4
    ) -> list[str]:
        out: list[str] = []
        for a in assets:
            if a.get("type") != "brand":
                continue
            attrs = a.get("attributes") or {}
            for term in [str(a.get("value") or ""), *(attrs.get("aliases") or [])]:
                handle = re.sub(r"[^a-z0-9]", "", term.casefold())
                if len(handle) >= min_length and handle not in out:
                    out.append(handle)
        for raw in extra:
            handle = re.sub(r"[^a-z0-9_.-]", "", str(raw).casefold().lstrip("@"))
            if len(handle) >= 3 and handle not in out:
                out.append(handle)
        return out

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        from koopa.modules.exposure.social import MaigretRunner

        cfg = effective_config(ctx.config)
        runner = self.runner or MaigretRunner(
            str(cfg.get("maigret_path") or "maigret"),
            top_sites=int(cfg.get("maigret_top_sites", 100)),
            timeout=float(cfg.get("maigret_timeout", 8.0)),
            run_timeout=float(cfg.get("maigret_run_timeout", 180.0)),
        )
        usernames = self.candidate_usernames(
            ctx.assets,
            list(cfg.get("usernames") or []),
            min_length=int(cfg.get("social_min_username_length", 4)),
        )
        if not usernames:
            self.notes.append("no brand assets; nothing to check")
            self.source_ok = True
            return
        official = {
            str(a.get("value") or "").lower().lstrip("@")
            for a in ctx.assets
            if a.get("type") == "social_account"
        }
        brand_ids: dict[str, Any] = {}
        for a in ctx.assets:
            if a.get("type") == "brand":
                brand_ids[re.sub(r"[^a-z0-9]", "", str(a.get("value") or "").casefold())] = a.get(
                    "id"
                )
        self.notes = []
        failures = 0
        results: list[tuple[str, list[Any]]] = []
        for username in usernames:
            self.stats["usernames"] += 1
            try:
                profiles = await runner.lookup(username)
            except Exception as exc:
                failures += 1
                self.notes.append(f"{username}: {type(exc).__name__}: {exc}")
                continue
            self.notes.append(f"{username}: {len(profiles)} claimed profiles")
            results.append((username, profiles))
        if failures and not results:
            self.source_ok = False
            self.source_error = "; ".join(self.notes)[:500] or "maigret failed"
            raise SourceFailed(self.source_error)
        self.source_ok = True
        for username, profiles in results:
            asset_id = None
            if brand_ids.get(username):
                with contextlib.suppress(ValueError):
                    asset_id = uuid.UUID(str(brand_ids[username]))
            for p in profiles:
                if p.username.lower() in official:
                    continue
                self.stats["profiles"] += 1
                yield RawEvent(
                    source=self.name,
                    module=Module.BRAND,
                    category="social-impersonation",
                    title=f"Possible brand impersonation account: @{p.username} on {p.site}",
                    description=(
                        f"maigret found a live profile for '{p.username}' on {p.site} "
                        f"(brand term: {username}); verify ownership."
                    ),
                    observables=[
                        ObservableIn(
                            type=EntityType.SOCIAL_PROFILE,
                            value=p.url,
                            attributes={
                                "site": p.site,
                                "username": p.username,
                                "platform": p.site.lower(),
                                "url": p.url,
                                "tags": list(p.tags),
                            },
                        )
                    ],
                    evidence={
                        "source": "maigret",
                        "site": p.site,
                        "username": p.username,
                        "url": p.url,
                        "matched_term": username,
                        "tags": list(p.tags),
                    },
                    confidence=0.6,
                    asset_id=asset_id,
                )


# ---------------------------------------------------------------- fake apps


@register
class FakeAppsCollector:
    """Search Google Play for apps using the brand name (google-play-scraper).

    Config: ``app_store_lang``, ``app_store_country``, ``app_search_limit``.
    Category: ``fake-app``. Official ``mobile_app`` assets are excluded.
    """

    name = "exposure.fake-apps"
    module = Module.BRAND
    schedule = "50 5 * * *"

    def __init__(self, store: Any | None = None) -> None:
        self.store = store
        self.notes: list[str] = []
        self.stats: dict[str, int] = {"terms": 0, "apps": 0}
        self.source_ok: bool = False
        self.source_error: str | None = None

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        from koopa.modules.exposure.apps import GooglePlayStore, match_app_text

        cfg = effective_config(ctx.config)
        store = self.store or GooglePlayStore(
            lang=str(cfg.get("app_store_lang") or "en"),
            country=str(cfg.get("app_store_country") or "pk"),
        )
        limit = int(cfg.get("app_search_limit", 20))
        official_ids = {
            str(a.get("value") or "").lower() for a in ctx.assets if a.get("type") == "mobile_app"
        }
        brands = [a for a in ctx.assets if a.get("type") == "brand"]
        self.notes = []
        ok = 0
        failures = 0
        seen: set[str] = set()
        for a in brands:
            attrs = a.get("attributes") or {}
            terms: list[str] = []
            for term in [str(a.get("value") or ""), *(attrs.get("aliases") or [])]:
                term = str(term).strip()
                if len(term) >= 3 and term.casefold() not in [t.casefold() for t in terms]:
                    terms.append(term)
            asset_id = None
            with contextlib.suppress(ValueError):
                asset_id = uuid.UUID(str(a.get("id")))
            for term in terms:
                self.stats["terms"] += 1
                try:
                    hits = await asyncio.to_thread(store.search, term, limit=limit)
                except Exception as exc:
                    failures += 1
                    self.notes.append(f"{term}: {type(exc).__name__}: {exc}")
                    continue
                ok += 1
                self.notes.append(f"google-play: {len(hits)} apps for {term}")
                for hit in hits:
                    if hit.app_id.lower() in official_ids or hit.app_id.lower() in seen:
                        continue
                    title_match = match_app_text(hit.title, term)
                    dev_match = match_app_text(hit.developer, term)
                    if not (title_match or dev_match):
                        continue
                    seen.add(hit.app_id.lower())
                    self.stats["apps"] += 1
                    url = f"https://play.google.com/store/apps/details?id={hit.app_id}"
                    yield RawEvent(
                        source=self.name,
                        module=Module.BRAND,
                        category="fake-app",
                        title=f"Brand-named app: {hit.title} ({hit.app_id})",
                        description=(
                            f"Google Play listing '{hit.title}' by "
                            f"{hit.developer or 'unknown developer'} uses brand term '{term}'; "
                            "verify ownership."
                        ),
                        observables=[
                            ObservableIn(
                                type=EntityType.MOBILE_APP,
                                value=hit.app_id,
                                attributes={
                                    "name": hit.title,
                                    "developer": hit.developer,
                                    "platform": "google_play",
                                    "url": url,
                                },
                            )
                        ],
                        evidence={
                            "store": "google_play",
                            "app_id": hit.app_id,
                            "title": hit.title,
                            "developer": hit.developer,
                            "developer_matches_brand": dev_match,
                            "score": hit.score,
                            "installs": hit.installs,
                            "url": url,
                            "matched_term": term,
                        },
                        # Developer name carrying the brand is weaker evidence of a fake app.
                        confidence=0.45 if dev_match else 0.7,
                        asset_id=asset_id,
                    )
        if failures and not ok:
            self.source_ok = False
            self.source_error = "; ".join(self.notes)[:500] or "google play search failed"
            raise SourceFailed(self.source_error)
        self.source_ok = True


# ---------------------------------------------------------------- news mentions


def news_context(term: str, name: str, attrs: dict[str, Any]) -> list[str]:
    """Words that must also appear next to a short, ambiguous alias (casefolded)."""
    words = [name, *(attrs.get("keywords") or [])]
    words += [x for x in attrs.get("aliases") or [] if len(x) > len(term)]
    for sector in [attrs.get("sector"), *(attrs.get("sectors") or [])]:
        if sector:
            words.append(str(sector))
            if "bank" in str(sector).casefold():
                words.append("bank")  # "banking" sector: "bank" alone is enough context
    return sorted({w.casefold().strip() for w in words if w and w.strip()})


def short_alias_hit(text: str, term: str, ctx_terms: list[str]) -> bool:
    """Is a short alias (BoA, BofA, HBL, Chase) really about the brand?

    Written exactly as the brand writes an acronym (2+ capitals: "BofA", "HBL") is enough;
    "Boa Vista", "BOA bike shoes" or the word "chase" need the brand's context too.
    """
    if sum(c.isupper() for c in term) >= 2 and re.search(rf"\b{re.escape(term)}\b", text):
        return True
    low = text.casefold()
    return any(c in low for c in ctx_terms)


@register
class NewsCollector:
    """Brand news mentions via RSS (Google News RSS per brand term; feedparser).

    Config: ``news_feeds`` (explicit RSS URLs), ``news_max_queries``, ``news_limit``,
    ``http_timeout``. Category: ``news-mention``.
    """

    name = "exposure.news"
    module = Module.BRAND
    schedule = "25 */4 * * *"

    def __init__(self, fetcher: Any | None = None) -> None:
        self.fetcher = fetcher
        self.notes: list[str] = []
        self.stats: dict[str, int] = {"queries": 0, "items": 0}
        self.source_ok: bool = False
        self.source_error: str | None = None

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        from koopa.modules.exposure.apps import match_app_text
        from koopa.modules.exposure.news import NewsFetcher, google_news_url

        cfg = effective_config(ctx.config)
        fetcher = self.fetcher or NewsFetcher(
            timeout=float(cfg.get("http_timeout", 20.0)),
            limit=int(cfg.get("news_limit", 20)),
        )
        max_queries = int(cfg.get("news_max_queries", 3))
        queries: list[tuple[str, str, list[str]]] = []
        seen_terms: set[str] = set()
        for a in ctx.assets:
            if a.get("type") != "brand":
                continue
            attrs = a.get("attributes") or {}
            name = " ".join(str(a.get("value") or "").split())
            for term in [name, *(attrs.get("aliases") or [])]:
                t = " ".join(term.split()).strip()
                key = re.sub(r"[^a-z0-9]+", "", t.casefold())
                if len(key) >= 3 and key not in seen_terms:
                    seen_terms.add(key)
                    ctx_terms = news_context(t, name, attrs) if len(key) <= 5 else []
                    queries.append((t, str(a.get("id") or ""), ctx_terms))
        targets: list[tuple[str, str | None, str, list[str]]] = []
        for term, aid, ctx_terms in queries[:max_queries]:
            targets.append((google_news_url(term), term, aid, ctx_terms))
        for url in [str(u) for u in (cfg.get("news_feeds") or []) if u]:
            targets.append((url, None, "", []))
        if not targets:
            self.notes.append("no brand assets or feeds; nothing to check")
            self.source_ok = True
            return
        self.notes = []
        ok = 0
        failures = 0
        seen: set[str] = set()
        for url, term, asset_id, ctx_terms in targets:
            self.stats["queries"] += 1
            items = await fetcher.fetch(url)
            err = getattr(fetcher, "error", None)
            if err:
                failures += 1
                self.notes.append(f"{term or url}: {err}")
                continue
            ok += 1
            self.notes.append(f"{term or url}: {len(items)} items")
            aid = None
            if asset_id:
                with contextlib.suppress(ValueError):
                    aid = uuid.UUID(asset_id)
            for item in items:
                if item.link in seen:
                    continue
                text = f"{item.title} {item.summary}"
                if term and not match_app_text(text, term):
                    continue
                if ctx_terms and not short_alias_hit(text, term or "", ctx_terms):
                    continue
                seen.add(item.link)
                self.stats["items"] += 1
                signals: dict[str, Any] = {}
                if item.published:
                    signals["created_at"] = item.published.isoformat()
                yield RawEvent(
                    source=self.name,
                    module=Module.BRAND,
                    category="news-mention",
                    title=f"News mention: {item.title}"[:500],
                    description=(item.summary or item.title)[:500],
                    observables=[ObservableIn(type=EntityType.URL, value=item.link)],
                    evidence={
                        "url": item.link,
                        "source": item.source,
                        "published": item.published.isoformat() if item.published else None,
                        "query": term,
                        "risk_keywords": item.risk_keywords,
                    },
                    signals=signals,
                    confidence=0.6,
                    asset_id=aid,
                )
        if failures and not ok:
            self.source_ok = False
            self.source_error = "; ".join(self.notes)[:500] or "news feeds failed"
            raise SourceFailed(self.source_error)
        self.source_ok = True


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
        self.stats: dict[str, int] = {"candidates": 0, "live": 0, "phishing": 0, "parked": 0}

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
                if res.parked and not res.is_phishing:
                    self.stats["parked"] += 1
                    yield parked_event(self.name, res, cand)
                elif res.is_phishing:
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
        favicon_hashes={int(h) for h in cfg.get("official_favicon_hashes") or []},
        favicon_max_distance=int(cfg.get("favicon_max_distance", 8)),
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


def parked_event(source: str, res: PageAnalysis, candidate: str | None = None) -> RawEvent:
    """Parked domains are inventory signal — not 'clean' and not phishing."""
    final = res.final_url or res.url
    return RawEvent(
        source=source,
        module=Module.BRAND,
        category="parked-domain",
        title=f"Parked domain: {final}",
        description=f"Page fingerprints match domain parking for {final}.",
        observables=[ObservableIn(type=EntityType.URL, value=final)],
        evidence={"page": res.evidence(), **({"candidate": candidate} if candidate else {})},
        signals={**res.signals(), "parked": True},
        confidence=0.7,
    )


# ---------------------------------------------------------------- dorks


@register
class DorksCollector:
    """Search-engine dorks (Google CSE / Apify) for brand mentions on t.me/Scribd/Pastebin.

    Config: ``dork_queries`` (extra explicit queries), ``dork_limit``, ``dork_max_queries``,
    ``http_timeout``. Category: ``dork-hit``.
    """

    name = "exposure.dorks"
    module = Module.BRAND
    schedule = "35 5 * * *"

    def __init__(self, client: Any | None = None) -> None:
        self.client = client
        self.notes: list[str] = []
        self.stats: dict[str, int] = {"queries": 0, "hits": 0}
        self.source_ok: bool = False
        self.source_error: str | None = None

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        from koopa.modules.exposure.apps import match_app_text
        from koopa.modules.exposure.dorks import DorkClient, default_queries
        from koopa.modules.triage.settings import get_triage_settings

        cfg = effective_config(ctx.config)
        client = self.client or DorkClient(
            get_triage_settings(),
            limit=int(cfg.get("dork_limit", 10)),
            timeout=float(cfg.get("http_timeout", 15.0)),
        )
        if self.client is None and not client.available():
            raise NotConfigured(
                "exposure.dorks needs KOOPA_GOOGLE_CSE_KEY + KOOPA_GOOGLE_CSE_CX or "
                "KOOPA_APIFY_TOKEN"
            )
        brands: list[tuple[str, str]] = []
        for a in ctx.assets:
            if a.get("type") == "brand":
                attrs = a.get("attributes") or {}
                for term in [str(a.get("value") or ""), *(attrs.get("aliases") or [])]:
                    t = " ".join(term.split()).strip()
                    if len(t) >= 3 and all(t.casefold() != b[0].casefold() for b in brands):
                        brands.append((t, str(a.get("id") or "")))
        targets: list[tuple[str, str, str]] = []
        for term, aid in brands:
            for q in default_queries(term):
                targets.append((q, term, aid))
        for q in [str(x) for x in (cfg.get("dork_queries") or []) if x]:
            targets.append((q, "", ""))
        targets = targets[: int(cfg.get("dork_max_queries", 4))]
        if targets:
            from koopa import usage

            granted = await usage.take(ctx.tenant_id, "search_queries_per_day", len(targets))
            if granted < len(targets):
                self.notes.append(
                    f"daily search budget: {granted} of {len(targets)} queries allowed"
                )
                targets = targets[:granted]
                if not targets:
                    self.source_ok = True
                    return
        if not targets:
            self.notes.append("no brand assets or queries; nothing to check")
            self.source_ok = True
            return
        owned = owned_domains(ctx.assets)
        self.notes = []
        ok = 0
        failures = 0
        seen: set[str] = set()
        if hasattr(client, "prefetch"):
            await client.prefetch([t[0] for t in targets])
        for query, term, asset_id in targets:
            self.stats["queries"] += 1
            results = await client.search(query)
            if client.error:
                failures += 1
                self.notes.append(f"{query}: {client.error}")
                continue
            ok += 1
            self.notes.append(f"{query}: {len(results)} results")
            aid = None
            if asset_id:
                with contextlib.suppress(ValueError):
                    aid = uuid.UUID(asset_id)
            for r in results:
                link = r.link
                if not link or link in seen:
                    continue
                host = link.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
                reg = registered_domain(host) if host else None
                if reg and reg in owned:
                    continue
                if term and not match_app_text(f"{r.title} {r.snippet} {link}", term):
                    continue
                seen.add(link)
                self.stats["hits"] += 1
                yield RawEvent(
                    source=self.name,
                    module=Module.BRAND,
                    category="dork-hit",
                    title=f"Dork hit: {r.title}"[:500],
                    description=(r.snippet or r.title)[:500],
                    observables=[ObservableIn(type=EntityType.URL, value=link)],
                    evidence={
                        "engine": getattr(client, "engine", None),
                        "query": query,
                        "title": r.title,
                        "snippet": r.snippet,
                    },
                    confidence=0.6,
                    asset_id=aid,
                )
        if failures and not ok:
            self.source_ok = False
            self.source_error = "; ".join(self.notes)[:500] or "dork search failed"
            raise SourceFailed(self.source_error)
        self.source_ok = True


# ---------------------------------------------------------------- newly registered domains


@register
class NrdCollector:
    """Newly Registered Domains feed (whoisds.com daily zip) matched against brand terms.

    Config: ``nrd_max_domains``, ``nrd_max_events``, ``nrd_similarity``.
    Category: ``lookalike-domain``.
    """

    name = "exposure.nrd"
    module = Module.BRAND
    schedule = "10 6 * * *"

    def __init__(self, loader: Any | None = None) -> None:
        self.loader = loader
        self.notes: list[str] = []
        self.stats: dict[str, int] = {"domains": 0, "matches": 0}
        self.source_ok: bool = False
        self.source_error: str | None = None

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        from koopa.core.pipeline.textmatch import similarity, skeleton
        from koopa.modules.exposure.nrd import fetch_nrd_domains

        cfg = effective_config(ctx.config)
        max_domains = int(cfg.get("nrd_max_domains", 300_000))
        max_events = int(cfg.get("nrd_max_events", 100))
        threshold = float(cfg.get("nrd_similarity", 0.8))
        if self.loader is not None:
            domains, err = await self.loader()
        else:
            domains, err = await fetch_nrd_domains(max_domains=max_domains)
        if err:
            self.source_ok = False
            self.source_error = err
            raise SourceFailed(err)
        self.source_ok = True
        self.stats["domains"] = len(domains)
        self.notes = [f"whoisds: {len(domains)} domains"]
        owned = owned_domains(ctx.assets)
        targets: list[tuple[str, str, str]] = []
        for a in ctx.assets:
            if a.get("type") != "brand":
                continue
            attrs = a.get("attributes") or {}
            for term in [str(a.get("value") or ""), *(attrs.get("aliases") or [])]:
                key = re.sub(r"[^a-z0-9]+", "", term.casefold())
                if len(key) >= 4 and all(key != t[1] for t in targets):
                    targets.append((str(term).strip(), key, str(a.get("id") or "")))
        if not targets:
            self.notes.append("no brand terms (>=4 chars); nothing to match")
            return
        emitted = 0
        for d in domains:
            if emitted >= max_events:
                break
            reg = registered_domain(d)
            if not reg or reg in owned:
                continue
            label = reg.split(".")[0]
            l_sk = skeleton(label).replace("-", "")
            for term, key, asset_id in targets:
                compact_hit = key in l_sk
                sim = 0.0
                if not compact_hit and abs(len(l_sk) - len(key)) <= 2:
                    sim = similarity(l_sk, key)
                if not (compact_hit or sim >= threshold):
                    continue
                aid = None
                if asset_id:
                    with contextlib.suppress(ValueError):
                        aid = uuid.UUID(asset_id)
                emitted += 1
                self.stats["matches"] += 1
                yield RawEvent(
                    source=self.name,
                    module=Module.BRAND,
                    category="lookalike-domain",
                    title=f"Newly registered lookalike domain: {reg} (matches {term})"[:500],
                    description=(
                        f"{reg} appeared in the whoisds newly-registered-domains feed and "
                        f"matches brand term '{term}'."
                    )[:500],
                    observables=[ObservableIn(type=EntityType.DOMAIN, value=reg)],
                    evidence={
                        "source": "whoisds-nrd",
                        "matched_term": term,
                        "similarity": round(sim, 3),
                        "compact_hit": compact_hit,
                    },
                    confidence=0.6,
                    asset_id=aid,
                )
                break


# ---------------------------------------------------------------- news review


def _brand_profile(assets: list[dict[str, Any]]) -> dict[str, Any]:
    brand = next((a for a in assets if a.get("type") == "brand"), None) or {}
    attrs = brand.get("attributes") or {}
    return {
        "name": brand.get("value") or "",
        "aliases": attrs.get("aliases") or [],
        "keywords": attrs.get("keywords") or [],
        "sectors": attrs.get("sectors") or [x for x in [attrs.get("sector")] if x],
        "countries": attrs.get("countries") or [x for x in [attrs.get("country")] if x],
        "official_domains": [a["value"] for a in assets if a.get("type") == "domain"],
    }


@register
class NewsReviewCollector:
    """exposure.news-review: open each new news mention (Lacus, when configured), keep its
    screenshot and text, and have the AI decide whether it is about the brand and how risky
    it is. The AI risk sets the finding's score; ``none`` closes it as a false positive.
    Each mention is reviewed once. Emits no new findings.
    """

    name = "exposure.news-review"
    module = Module.BRAND
    schedule = "40 */2 * * *"

    def __init__(self, client: Any = None, provider: Any = None) -> None:
        self.client = client
        self.provider = provider
        self.stats: dict[str, int] = {"reviewed": 0, "captured": 0, "closed": 0, "raised": 0}

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        import base64

        from sqlalchemy.orm.attributes import flag_modified

        from koopa.bus import publish_finding_change
        from koopa.modules.analyst.fetch import html_to_text
        from koopa.modules.darkweb.settings import get_darkweb_settings
        from koopa.modules.exposure import newsreview
        from koopa.modules.triage.collectors import OPEN, _default_provider, apply_ai_verdict
        from koopa.usage import MeteredProvider

        cfg = ctx.config or {}
        provider = self.provider if self.provider is not None else _default_provider()
        if provider is None:
            raise NotConfigured("exposure.news-review needs the AI analyst (LLM) configured")
        provider = MeteredProvider(provider, ctx.tenant_id)
        if self.client is None and get_darkweb_settings().lacus_url.strip():
            from koopa.modules.darkweb.lacus import LacusClient

            self.client = LacusClient(
                get_darkweb_settings().lacus_url, timeout=float(cfg.get("page_wait", 90))
            )
        async with tenant_session(ctx.tenant_id) as s:
            rows = (
                await s.execute(
                    select(Finding.id, Finding.title, Finding.description, Finding.evidence)
                    .where(Finding.category == "news-mention", Finding.status.in_(OPEN))
                    .order_by(Finding.risk_score.desc(), Finding.last_seen.desc())
                )
            ).all()
        todo = [r for r in rows if not (r.evidence or {}).get("inspection")]
        todo = todo[: int(cfg.get("max_articles", 10))]
        profile = _brand_profile(ctx.assets)
        escalated = []
        for fid, title, description, evidence in todo:
            ev = evidence or {}
            url = str(ev.get("url") or "")
            headline = title.removeprefix("News mention: ")
            record: dict[str, Any] = {
                "source": "news-review",
                "checked_at": datetime.now(UTC).isoformat(),
                "url": url,
                "title": headline,
            }
            meta: dict[str, Any] = {
                "customer": profile,
                "matched_keyword": ev.get("query"),
                "headline": headline,
                "snippet": description,
                "publisher": ev.get("source"),
                "published": ev.get("published"),
            }
            image = None
            if self.client is not None and url:
                try:
                    cap = await self.client.capture(url)
                    text, page_title = html_to_text(cap.html or "")
                    record |= {"status": "ok", "final_url": cap.final_url or url}
                    if page_title:
                        record["title"] = page_title
                    meta["article_text"] = text[:4000]
                    if cap.png:
                        image = cap.png
                        record["screenshot"] = (
                            "data:image/png;base64," + base64.b64encode(cap.png).decode()
                        )
                    self.stats["captured"] += 1
                except Exception as exc:  # noqa: BLE001 - rate the headline instead
                    busy = type(exc).__name__ == "LacusBusy"
                    record |= {
                        "status": "headline_only" if busy else "unreachable",
                        "error": str(exc)[:300],
                    }
            else:
                record["status"] = "headline_only"
            try:
                record["ai"] = await newsreview.rate(meta, provider, image=image)
                self.stats["reviewed"] += 1
            except Exception as exc:  # noqa: BLE001 - one bad answer must not stop the run
                log.warning("news review failed for %s", url, exc_info=True)
                record["ai_error"] = str(exc)[:300]
            async with tenant_session(ctx.tenant_id) as s:
                f = await s.get(Finding, fid)
                if f is None:
                    continue
                f.evidence = {**(f.evidence or {}), "inspection": record}
                flag_modified(f, "evidence")
                if record.get("ai") and apply_ai_verdict(f, record["ai"]):
                    escalated.append(fid)
                    self.stats["raised"] += 1
                if f.status == FindingStatus.FALSE_POSITIVE.value:
                    self.stats["closed"] += 1
                await s.commit()
        for fid in escalated:
            await publish_finding_change(ctx.tenant_id, fid, "escalated")
        return
        yield  # async generator with no new events
