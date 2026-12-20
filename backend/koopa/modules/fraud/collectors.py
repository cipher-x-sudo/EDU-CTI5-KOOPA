"""Fraud collectors. Both run every message through the same text-intelligence path
(:mod:`koopa.modules.fraud.analysis`).

``fraud.reports-file``
    Imports complaint exports (CSV or JSON lines) from a path, e.g. a bank's fraud
    desk or call-centre system. Reports are stored in ``fraud_reports`` (idempotent on
    re-import) and each yields ``scam-number`` / ``scam-campaign`` events.

    Config: ``path`` (required), ``format`` (``csv`` | ``jsonl``, default from the
    extension), ``channel`` (default channel, ``other``), ``store`` (default true),
    ``require_match`` (default false), ``batch_size`` (default 500),
    ``max_records`` (default 100000), ``fields`` (column mapping, e.g.
    ``{"text": "complaint_details", "number": "caller_msisdn"}``).

``fraud.telegram``
    Reads public Telegram channels and groups where scams are advertised or reported.

    Config: ``chats`` (list of usernames), ``limit`` (default 200), ``since_hours``
    (default 24), ``min_score`` (default 0.5), ``victim_reports`` (true when the chats
    are victim-report groups), ``require_match`` (default true), ``source``
    (``telethon`` | ``jsonl``), ``path`` (for ``jsonl``), ``api_id``, ``api_hash``,
    ``session`` (or the ``KOOPA_TELEGRAM_*`` environment variables).
"""

import csv
import hashlib
import json
import uuid
from collections import Counter
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from koopa.collectors import CollectorContext, NotConfigured, SourceFailed, register
from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent
from koopa.core.pipeline.matcher import AssetMatcher, AssetRef
from koopa.core.pipeline.processor import load_matcher
from koopa.db import tenant_session
from koopa.modules.fraud.analysis import analyze, build_events, suspect_numbers
from koopa.modules.fraud.models import Channel
from koopa.modules.fraud.service import ReportInput, ingest_reports
from koopa.modules.fraud.sources import JsonlMessageSource, MessageSource, TelethonSource

# Column names commonly found in complaint exports, per field (first match wins).
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "text": (
        "text",
        "message",
        "sms",
        "complaint",
        "complaint_text",
        "description",
        "details",
        "body",
    ),
    "number": ("number", "phone", "caller", "caller_id", "sender", "msisdn", "from", "scam_number"),
    "channel": ("channel", "medium", "source_channel", "type"),
    "reported_at": ("reported_at", "date", "timestamp", "created_at", "time", "datetime"),
    "reporter": ("reporter", "complainant", "customer_id", "victim", "reporter_phone", "cif"),
    "external_id": ("id", "external_id", "complaint_id", "ticket", "ticket_id", "ref"),
}

_CHANNEL_ALIASES = {
    "voice": "call",
    "phone": "call",
    "phone call": "call",
    "text": "sms",
    "wa": "whatsapp",
    "fb": "facebook",
    "messenger": "facebook",
    "tg": "telegram",
    "website": "web",
    "email": "other",
}


def matcher_from_snapshot(assets: list[dict[str, Any]]) -> AssetMatcher:
    refs = [
        AssetRef(
            uuid.UUID(str(a["id"])),
            a["type"],
            a["value"],
            int(a.get("criticality", 3)),
            a.get("attributes") or {},
        )
        for a in assets
    ]
    return AssetMatcher(refs)


def _channel(value: Any, default: str) -> str:
    v = str(value or "").strip().casefold()
    v = _CHANNEL_ALIASES.get(v, v)
    return v if v in {c.value for c in Channel} else default


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, UTC)
    s = str(value).strip()
    for fmt in (None, "%d/%m/%Y %H:%M", "%d/%m/%Y", "%d-%m-%Y %H:%M", "%d-%m-%Y"):
        try:
            d = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s, fmt)
        except ValueError:
            continue
        return d if d.tzinfo else d.replace(tzinfo=UTC)
    return None


def _resolve_fields(keys: list[str], explicit: dict[str, str]) -> dict[str, str | None]:
    lower = {k.casefold().strip(): k for k in keys}
    out: dict[str, str | None] = {}
    for f, aliases in FIELD_ALIASES.items():
        if f in explicit:
            out[f] = explicit[f]
            continue
        out[f] = next((lower[a] for a in aliases if a in lower), None)
    return out


def read_records(path: str | Path, fmt: str | None = None) -> Iterator[dict[str, Any]]:
    p = Path(path)
    fmt = (fmt or p.suffix.lstrip(".")).lower()
    if fmt in ("jsonl", "ndjson", "json"):
        with p.open(encoding="utf-8-sig") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)
    elif fmt in ("csv", "tsv", "txt"):
        with p.open(encoding="utf-8-sig", newline="") as fh:
            yield from csv.DictReader(fh, delimiter="\t" if fmt == "tsv" else ",")
    else:
        raise ValueError(f"unsupported format: {fmt}")


def records_to_inputs(
    records: Iterator[dict[str, Any]],
    *,
    file_key: str,
    default_channel: str = "other",
    fields: dict[str, str] | None = None,
    max_records: int = 100_000,
) -> Iterator[ReportInput]:
    resolved: dict[str, str | None] | None = None
    for n, rec in enumerate(records, start=1):
        if n > max_records:
            return
        if resolved is None:
            resolved = _resolve_fields(list(rec), fields or {})

        def get(f: str, rec: dict[str, Any] = rec, cols: dict[str, str | None] = resolved) -> Any:
            col = cols.get(f)
            return rec.get(col) if col else None

        text = str(get("text") or "").strip()
        number = str(get("number") or "").strip() or None
        if not text and not number:
            continue
        ext = get("external_id")
        yield ReportInput(
            text=text or f"Reported number {number}",
            channel=_channel(get("channel"), default_channel),
            number=number,
            reporter=str(get("reporter")) if get("reporter") else None,
            reported_at=_parse_dt(get("reported_at")),
            external_id=str(ext) if ext not in (None, "") else f"{file_key}:{n}",
        )


@register
class ReportsFileCollector:
    name = "fraud.reports-file"
    module = Module.FRAUD
    schedule = "0 * * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        cfg = ctx.config
        path = cfg.get("path")
        if not path:
            raise NotConfigured("fraud.reports-file needs config.path")
        digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16]
        inputs = records_to_inputs(
            read_records(path, cfg.get("format")),
            file_key=cfg.get("file_key") or digest,
            default_channel=_channel(cfg.get("channel"), "other"),
            fields=cfg.get("fields"),
            max_records=int(cfg.get("max_records", 100_000)),
        )
        require_match = bool(cfg.get("require_match", False))
        batch_size = max(1, int(cfg.get("batch_size", 500)))

        if not cfg.get("store", True):
            matcher = matcher_from_snapshot(ctx.assets)
            counts: Counter[tuple[str, str]] = Counter()
            for item in inputs:
                a = analyze(item.text, matcher, [item.number] if item.number else None)
                for n in suspect_numbers(a.extraction):
                    counts[("phone", n)] += 1
                for ev in build_events(
                    a,
                    source=self.name,
                    channel=item.channel,
                    reported=True,
                    report_counts=dict(counts),
                    require_match=require_match,
                    observed_at=item.reported_at,
                ):
                    yield ev
            return

        batch: list[ReportInput] = []

        async def flush(items: list[ReportInput]) -> list[RawEvent]:
            async with tenant_session(ctx.tenant_id) as s:
                matcher = await load_matcher(s)
                outcomes = await ingest_reports(
                    s,
                    ctx.tenant_id,
                    items,
                    source=self.name,
                    matcher=matcher,
                    require_match=require_match,
                )
            return [ev for o in outcomes for ev in o.events]

        for item in inputs:
            batch.append(item)
            if len(batch) >= batch_size:
                for ev in await flush(batch):
                    yield ev
                batch = []
        if batch:
            for ev in await flush(batch):
                yield ev


@register
class TelegramCollector:
    name = "fraud.telegram"
    module = Module.FRAUD
    schedule = "*/30 * * * *"

    def __init__(self, source: MessageSource | None = None):
        self._source = source

    @staticmethod
    def make_source(cfg: dict[str, Any]) -> MessageSource:
        if cfg.get("source") == "jsonl":
            return JsonlMessageSource(cfg["path"])
        return TelethonSource(cfg.get("api_id"), cfg.get("api_hash"), cfg.get("session"))

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        cfg = ctx.config
        if self._source is None:
            import os

            if cfg.get("source") == "jsonl":
                if not cfg.get("path"):
                    raise NotConfigured("fraud.telegram jsonl source needs config.path")
            else:
                api_id = cfg.get("api_id") or os.environ.get("KOOPA_TELEGRAM_API_ID")
                api_hash = cfg.get("api_hash") or os.environ.get("KOOPA_TELEGRAM_API_HASH")
                if not api_id or not api_hash:
                    raise NotConfigured(
                        "fraud.telegram needs config.api_id and config.api_hash "
                        "(or KOOPA_TELEGRAM_API_ID / KOOPA_TELEGRAM_API_HASH)"
                    )
            if not cfg.get("chats"):
                raise NotConfigured("fraud.telegram needs config.chats")
        source = self._source or self.make_source(cfg)
        chats = list(cfg.get("chats", []))
        limit = int(cfg.get("limit", 200))
        since = datetime.now(UTC) - timedelta(hours=float(cfg.get("since_hours", 24)))
        min_score = float(cfg.get("min_score", 0.5))
        victim_reports = bool(cfg.get("victim_reports", False))
        require_match = bool(cfg.get("require_match", True))
        matcher = matcher_from_snapshot(ctx.assets)
        seen: Counter[tuple[str, str]] = Counter()

        async for msg in source.messages(chats, since, limit):
            a = analyze(msg.text, matcher)
            if a.classification.score < min_score and not victim_reports:
                continue
            for n in suspect_numbers(a.extraction):
                seen[("phone", n)] += 1
            events = build_events(
                a,
                source=self.name,
                channel=Channel.TELEGRAM.value,
                reported=victim_reports,
                report_counts=dict(seen) if victim_reports else None,
                require_match=require_match,
                observed_at=msg.date,
            )
            for ev in events:
                ev.evidence["telegram"] = {"chat": msg.chat, "message_id": msg.id, "url": msg.url}
                primary = ev.observables[0]
                if not victim_reports and primary.type == "x-koopa-phone-number":
                    ev.evidence["sightings_in_run"] = seen[("phone", primary.value)]
                yield ev


@register
class PhaasCollector:
    """Marketplace PhaaS tracker feed (Classiscam/Telekopye) brand indicators + kit domains.

    Config: ``phaas_max_events`` (default 100). Category: ``fake-scheme``.
    """

    name = "fraud.phaas"
    module = Module.FRAUD
    schedule = "40 */6 * * *"

    def __init__(self, loader: Any | None = None) -> None:
        self.loader = loader
        self.notes: list[str] = []
        self.stats: dict[str, int] = {"domains": 0, "indicators": 0, "matches": 0}
        self.source_ok: bool = False
        self.source_error: str | None = None

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        from koopa.modules.fraud.phaas import fetch_phaas_feed

        feed = await (self.loader() if self.loader else fetch_phaas_feed())
        if feed.error and not feed.domains and not feed.indicators:
            self.source_ok = False
            self.source_error = feed.error
            raise SourceFailed(feed.error)
        self.source_ok = True
        self.stats["domains"] = len(feed.domains)
        self.stats["indicators"] = len(feed.indicators)
        note = f"phaas: {len(feed.domains)} domains, {len(feed.indicators)} indicators"
        self.notes = [note + (f" ({feed.error})" if feed.error else "")]
        terms: list[tuple[str, str]] = []
        for a in ctx.assets:
            if a.get("type") == "brand":
                attrs = a.get("attributes") or {}
                for term in [str(a.get("value") or ""), *(attrs.get("aliases") or [])]:
                    t = " ".join(term.split()).strip()
                    if len(t) >= 3:
                        terms.append((t, str(a.get("id") or "")))
            elif a.get("type") == "domain":
                terms.append((str(a.get("value") or ""), str(a.get("id") or "")))
        max_events = int((ctx.config or {}).get("phaas_max_events", 100))
        emitted = 0
        seen: set[str] = set()

        def aid_for(asset_id: str) -> uuid.UUID | None:
            if not asset_id:
                return None
            try:
                return uuid.UUID(asset_id)
            except ValueError:
                return None

        for term, asset_id in terms:
            if emitted >= max_events:
                break
            tl = term.casefold()
            compact = tl.replace(" ", "")
            for row in feed.indicators:
                if emitted >= max_events:
                    break
                brand = str(row.get("brand") or "").casefold()
                ind = str(row.get("indicator") or "").strip()
                if not ind or ind in seen:
                    continue
                if tl in brand or compact in ind.casefold():
                    seen.add(ind)
                    emitted += 1
                    self.stats["matches"] += 1
                    obs_type = EntityType.URL if ind.startswith("http") else EntityType.DOMAIN
                    yield RawEvent(
                        source=self.name,
                        module=Module.FRAUD,
                        category="fake-scheme",
                        title=f"PhaaS indicator for {term}: {ind}"[:500],
                        description=(
                            f"Marketplace PhaaS tracker lists {ind} (brand "
                            f"{row.get('brand') or '?'}, operator {row.get('operator') or '?'}, "
                            f"first seen {row.get('first_seen') or '?'})."
                        )[:500],
                        observables=[ObservableIn(type=obs_type, value=ind)],
                        evidence={
                            "source": "marketplace-phaas-tracker",
                            "brand": row.get("brand"),
                            "operator": row.get("operator"),
                            "type": row.get("type"),
                            "first_seen": row.get("first_seen"),
                            "notes": row.get("notes"),
                        },
                        confidence=0.7,
                        asset_id=aid_for(asset_id),
                    )
            for d in feed.domains:
                if emitted >= max_events:
                    break
                if d in seen:
                    continue
                if compact and compact in d.replace("-", "").replace(".", ""):
                    seen.add(d)
                    emitted += 1
                    self.stats["matches"] += 1
                    yield RawEvent(
                        source=self.name,
                        module=Module.FRAUD,
                        category="fake-scheme",
                        title=f"PhaaS kit domain for {term}: {d}"[:500],
                        description=(
                            f"Marketplace PhaaS tracker lists kit/redirector domain {d} "
                            f"(matches brand term '{term}')."
                        )[:500],
                        observables=[ObservableIn(type=EntityType.DOMAIN, value=d)],
                        evidence={
                            "source": "marketplace-phaas-tracker",
                            "feed": "domains.txt",
                            "matched_term": term,
                        },
                        confidence=0.7,
                        asset_id=aid_for(asset_id),
                    )
