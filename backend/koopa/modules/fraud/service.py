"""Storing complaints and turning them into pipeline events (shared by the API and collectors)."""

import hashlib
import hmac
import os
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.pipeline.events import RawEvent
from koopa.core.pipeline.matcher import AssetMatcher
from koopa.modules.fraud.analysis import (
    Analysis,
    analyze,
    build_events,
    primary_campaign_indicator,
    suspect_numbers,
)
from koopa.modules.fraud.extract import classify_phone
from koopa.modules.fraud.models import MAX_TEXT, Channel, FraudReport
from koopa.modules.fraud.textnorm import clean, fold

# Optional server-side secret mixed into reporter hashes (set in production).
PEPPER_ENV = "KOOPA_FRAUD_REPORTER_PEPPER"


@dataclass
class ReportInput:
    text: str
    channel: str = Channel.OTHER.value
    number: str | None = None  # caller ID / sender, when given outside the text
    reporter: str | None = None  # victim identifier (phone, customer id); stored hashed
    reported_at: datetime | None = None
    external_id: str | None = None  # id in the source system, makes imports idempotent


@dataclass
class ReportOutcome:
    report_id: uuid.UUID | None
    duplicate: bool
    analysis: Analysis
    events: list[RawEvent] = field(default_factory=list)
    report_counts: dict[str, int] = field(default_factory=dict)


def hash_reporter(tenant_id: uuid.UUID, reporter: str | None) -> str | None:
    """Keyed, tenant-scoped hash: the same victim links their reports, never across tenants."""
    if not reporter or not reporter.strip():
        return None
    value = clean(reporter).strip()
    value = phone[0] if (phone := classify_phone(value)) else value.casefold()
    key = f"{os.environ.get(PEPPER_ENV, '')}:{tenant_id}".encode()
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def fingerprint(source: str, item: ReportInput, reporter_hash: str | None) -> str:
    if item.external_id:
        raw = f"ext|{source}|{item.external_id}"
    else:
        ts = item.reported_at.isoformat() if item.reported_at else ""
        raw = (
            f"txt|{item.channel}|{reporter_hash or '-'}|{item.number or '-'}|{ts}|{fold(item.text)}"
        )
    return hashlib.sha256(raw.encode()).hexdigest()


async def count_reports(session: AsyncSession, kind: str, value: str) -> int:
    """How many stored reports name this indicator (phone numbers use the GIN array index)."""
    if kind == "phone":
        cond = FraudReport.numbers.contains([value])
    else:
        group = {
            "url": "urls",
            "telegram": "telegram",
            "iban": "ibans",
            "wallet": "wallets",
            "bank-account": "accounts",
        }.get(kind)
        if group is None:
            return 0
        cond = FraudReport.entities.contains({group: [{"value": value}]})
    return await session.scalar(select(func.count()).where(cond)) or 0


async def ingest_reports(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    items: list[ReportInput],
    *,
    source: str,
    matcher: AssetMatcher | None,
    require_match: bool = False,
) -> list[ReportOutcome]:
    """Analyse and store reports; return the pipeline events each new report produces.

    Duplicates (same fingerprint) are not stored again and produce no events. Reports
    are processed in order, so the second report of a number in a batch already counts
    the first one.
    """
    outcomes: list[ReportOutcome] = []
    for item in items:
        text = clean(item.text)[:MAX_TEXT]
        numbers = [item.number] if item.number else None
        analysis = analyze(text, matcher, numbers)
        ex, cls = analysis.extraction, analysis.classification
        reporter_hash = hash_reporter(tenant_id, item.reporter)
        reported_at = item.reported_at or datetime.now(UTC)
        if reported_at.tzinfo is None:
            reported_at = reported_at.replace(tzinfo=UTC)
        stmt = (
            insert(FraudReport)
            .values(
                tenant_id=tenant_id,
                channel=item.channel,
                source=source[:64],
                external_id=(item.external_id or None) and item.external_id[:128],
                fingerprint=fingerprint(source, item, reporter_hash),
                reporter_hash=reporter_hash,
                raw_text=ex.redacted_text[:MAX_TEXT],
                language=cls.language,
                entities=ex.as_dict(),
                numbers=suspect_numbers(ex),
                scam_label=cls.label,
                scam_score=cls.score,
                matched_asset_id=analysis.brand.asset.id if analysis.brand else None,
                reported_at=reported_at,
            )
            .on_conflict_do_nothing(index_elements=[FraudReport.tenant_id, FraudReport.fingerprint])
            .returning(FraudReport.id)
        )
        report_id = (await session.execute(stmt)).scalar_one_or_none()
        if report_id is None:
            outcomes.append(ReportOutcome(None, True, analysis))
            continue

        counts: dict[tuple[str, str], int] = {}
        for n in suspect_numbers(ex):
            counts[("phone", n)] = await count_reports(session, "phone", n)
        if (c := primary_campaign_indicator(ex)) is not None:
            counts[(c.kind, c.value)] = await count_reports(session, c.kind, c.value)
        events = build_events(
            analysis,
            source=source,
            channel=item.channel,
            reported=True,
            report_counts=counts,
            report_id=str(report_id),
            require_match=require_match,
            observed_at=reported_at,
        )
        outcomes.append(
            ReportOutcome(
                report_id,
                False,
                analysis,
                events,
                {f"{k}:{v}": n for (k, v), n in counts.items()},
            )
        )
    return outcomes


def summary(outcome: ReportOutcome) -> dict[str, Any]:
    cls = outcome.analysis.classification
    brand = outcome.analysis.brand
    return {
        "report_id": outcome.report_id,
        "duplicate": outcome.duplicate,
        "scam_label": cls.label,
        "scam_score": cls.score,
        "language": cls.language,
        "numbers": suspect_numbers(outcome.analysis.extraction),
        "matched_asset_id": brand.asset.id if brand else None,
        "events": len(outcome.events),
        "report_counts": outcome.report_counts,
    }
