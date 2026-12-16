"""Identity exposure storage, matching and pipeline events."""

from __future__ import annotations

import contextlib
import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.bus import commit_and_publish_changes
from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent
from koopa.core.pipeline.matcher import AssetMatcher, Match
from koopa.core.pipeline.processor import process_event
from koopa.modules.identity.models import IdentityExposure
from koopa.modules.identity.privacy import (
    decrypt_reveal_field,
    encrypt_reveal_field,
    hash_credential,
    mask_email,
    mask_value,
    person_key,
    strength_meta,
)
from koopa.modules.identity.settings import get_identity_settings
from koopa.modules.identity.stealer_parse import ParsedCredential, parse_bytes, service_domain

log = logging.getLogger("koopa.identity")

_SSO_HINTS = (
    "login.microsoftonline.com",
    "accounts.google.com",
    "okta.com",
    "/sso",
    "/oauth",
    "vpn.",
    "/adfs/",
)


@dataclass
class ExposureDraft:
    category: str
    source: str
    email: str | None = None
    username: str | None = None
    password: str | None = None
    service_url: str | None = None
    cookies: list[dict[str, Any]] = field(default_factory=list)
    observed_at: datetime | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    malware_family: str = ""
    require_match: bool = True


@dataclass
class ImportStats:
    matched: int = 0
    ignored: int = 0
    duplicates: int = 0
    exposures_created: int = 0
    events: list[RawEvent] = field(default_factory=list)


def fingerprint(draft: ExposureDraft) -> str:
    parts = [
        draft.category,
        draft.source,
        (draft.email or "").casefold(),
        (draft.username or "").casefold(),
        draft.service_url or "",
        draft.malware_family,
    ]
    raw = "|".join(parts)
    return hashlib.sha256(raw.encode()).hexdigest()


def _email_from_username(username: str) -> str | None:
    return username if "@" in username else None


def _match_person(matcher: AssetMatcher, email: str | None, username: str | None) -> Match | None:
    """Prefer a person asset when email/username matches attributes or the display name."""
    em = (email or "").casefold().strip()
    un = (username or "").casefold().strip()
    best: Match | None = None
    for asset in matcher.assets.values():
        if asset.type != "person":
            continue
        attrs = asset.attributes or {}
        attr_email = str(attrs.get("email") or "").casefold().strip()
        if em and attr_email and em == attr_email:
            return Match(asset, "exact", 1.0, {"person_email": True})
        if un and asset.value.casefold() == un:
            return Match(asset, "exact", 0.95, {"person_username": True})
        if em and asset.value.casefold() in em:
            cand = Match(asset, "keyword", 0.7, {"person_name_in_email": True})
            if best is None or cand.score > best.score:
                best = cand
    return best


def match_for_credential(
    matcher: AssetMatcher | None,
    email: str | None,
    username: str | None,
    url: str | None,
) -> Match | None:
    if not matcher:
        return None
    if m := _match_person(matcher, email, username):
        return m
    em = email or (_email_from_username(username or "") if username else None)
    if em:
        if m := matcher.match(EntityType.EMAIL, em, {"domain": em.split("@")[-1]}):
            return m
        if m := matcher.match_text(em.split("@")[0]):
            return m
    if username and not em and (m := matcher.match_text(username)):
        return m
    host = service_domain(url or "")
    if host:
        if m := matcher.match(EntityType.DOMAIN, host, {}):
            return m
        if m := matcher.match(EntityType.URL, url or f"https://{host}", {"host": host}):
            return m
    return None


def _cookies_live(cookies: list[dict[str, Any]], now: datetime | None = None) -> bool:
    now = now or datetime.now(UTC)
    for c in cookies:
        exp = c.get("expires_at")
        if not exp:
            continue
        if isinstance(exp, str):
            with contextlib.suppress(Exception):
                exp = datetime.fromisoformat(exp)
        if isinstance(exp, datetime):
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=UTC)
            if exp > now:
                return True
    return False


def _corporate_sso(url: str | None) -> bool:
    if not url:
        return False
    low = url.casefold()
    return any(h in low for h in _SSO_HINTS)


async def password_reused(session: AsyncSession, tenant_id: uuid.UUID, pw_hash: str | None) -> bool:
    if not pw_hash:
        return False
    n = await session.scalar(
        select(func.count())
        .select_from(IdentityExposure)
        .where(
            IdentityExposure.tenant_id == tenant_id,
            IdentityExposure.password_hash == pw_hash,
        )
    )
    return (n or 0) > 0


def build_signals(
    draft: ExposureDraft,
    match: Match | None,
    *,
    reused: bool,
    settings_days: int,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    signals: dict[str, Any] = {}
    if draft.cookies and _cookies_live(draft.cookies, now):
        signals["live_session_cookie"] = True
        signals["session_cookies"] = True
    obs = draft.observed_at or now
    if obs.tzinfo is None:
        obs = obs.replace(tzinfo=UTC)
    if (now - obs).days <= settings_days:
        signals["recent_infection"] = True
    if _corporate_sso(draft.service_url):
        signals["corporate_sso_url"] = True
    if reused:
        signals["password_reused"] = True
    if match and match.asset.criticality >= 5 and match.asset.type == "person":
        signals["vip"] = True
    if draft.category == "breach-exposure" and (now - obs).days > 365:
        signals["old_breach"] = True
    return signals


def classify_parsed(c: ParsedCredential) -> str:
    if c.cookies and not c.password:
        return "session-cookie-exposure"
    if c.malware_family or c.password:
        return "infostealer-infection" if c.malware_family else "leaked-credential"
    return str(c.meta.get("category_hint") or "leaked-credential")


def parsed_to_draft(c: ParsedCredential, source: str) -> ExposureDraft:
    email = c.username if c.username and "@" in c.username else None
    username = c.username if not email else None
    cookies = [
        {
            "name": ck.name,
            "domain": ck.domain,
            "expires_at": ck.expires_at.isoformat() if ck.expires_at else None,
        }
        for ck in c.cookies
    ]
    return ExposureDraft(
        category=classify_parsed(c),
        source=source,
        email=email,
        username=username,
        password=c.password or None,
        service_url=c.url or None,
        cookies=cookies,
        observed_at=c.observed_at,
        evidence={"malware_family": c.malware_family} if c.malware_family else {},
        malware_family=c.malware_family,
    )


async def store_exposure(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    draft: ExposureDraft,
    matcher: AssetMatcher | None,
) -> tuple[IdentityExposure | None, str]:
    """Insert exposure row; return ``(row, status)`` where status is created|duplicate|ignored."""
    settings = get_identity_settings()
    match = match_for_credential(matcher, draft.email, draft.username, draft.service_url)
    if draft.require_match and match is None:
        return None, "ignored"

    pw_hash = hash_credential(tenant_id, draft.password) if draft.password else None
    reused = await password_reused(session, tenant_id, pw_hash)
    signals = build_signals(
        draft, match, reused=reused, settings_days=settings.recent_infection_days
    )
    if match and match.asset.criticality >= 5 and match.asset.type == "person":
        draft.category = "vip-exposure"

    fp = fingerprint(draft)
    email_masked = mask_email(draft.email) if draft.email else ""
    username_masked = mask_value(draft.username) if draft.username else ""
    if not email_masked and draft.username and "@" in draft.username:
        email_masked = mask_email(draft.username)

    row_values = {
        "tenant_id": tenant_id,
        "category": draft.category,
        "source": draft.source[:64],
        "fingerprint": fp,
        "person_key": person_key(tenant_id, draft.email, draft.username or draft.email),
        "email_masked": email_masked,
        "username_masked": username_masked,
        "email_cipher": encrypt_reveal_field(draft.email) if draft.email else None,
        "username_cipher": encrypt_reveal_field(draft.username) if draft.username else None,
        "password_masked": mask_value(draft.password or "", keep_end=0) if draft.password else "",
        "password_hash": pw_hash or None,
        "password_meta": strength_meta(draft.password or "") if draft.password else {},
        "service_url": (draft.service_url or "")[:2048] or None,
        "service_domain": service_domain(draft.service_url or "") or None,
        "cookies": draft.cookies,
        "has_live_cookie": bool(signals.get("live_session_cookie")),
        "signals": signals,
        "evidence": draft.evidence,
        "matched_asset_id": match.asset.id if match else None,
        "observed_at": draft.observed_at or datetime.now(UTC),
    }
    stmt = (
        insert(IdentityExposure)
        .values(**row_values)
        .on_conflict_do_nothing(
            index_elements=[IdentityExposure.tenant_id, IdentityExposure.fingerprint]
        )
        .returning(IdentityExposure)
    )
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        return None, "duplicate"
    return row, "created"


def _plain_email(row: IdentityExposure) -> str | None:
    if row.email_cipher:
        with contextlib.suppress(ValueError):
            return decrypt_reveal_field(row.email_cipher)
    return None


def _plain_username(row: IdentityExposure) -> str | None:
    if row.username_cipher:
        with contextlib.suppress(ValueError):
            return decrypt_reveal_field(row.username_cipher)
    return None


def build_event(row: IdentityExposure, source: str | None = None) -> RawEvent:
    observables: list[ObservableIn] = []
    email = _plain_email(row)
    username = _plain_username(row)
    primary = email or username
    if primary:
        kind = EntityType.EMAIL if "@" in primary else EntityType.USER_ACCOUNT
        observables.append(ObservableIn(type=kind, value=primary))
    if row.service_domain:
        observables.append(ObservableIn(type=EntityType.DOMAIN, value=row.service_domain))
    if not observables:
        observables.append(ObservableIn(type=EntityType.USER_ACCOUNT, value="unknown"))
    if primary and "@" in primary:
        label = mask_email(primary)
    else:
        label = mask_value(primary or "") or row.service_domain or "exposure"
    title = f"{row.category}: {label}"
    return RawEvent(
        source=source or row.source,
        module=Module.IDENTITY,
        category=row.category,
        observables=observables,
        title=title,
        description="Identity exposure recorded",
        evidence={k: v for k, v in row.evidence.items() if k != "password"},
        signals=row.signals,
        confidence=0.85,
        asset_id=row.matched_asset_id,
        require_match=False,
        observed_at=row.observed_at,
    )


async def import_stealer_bytes(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    data: bytes,
    *,
    filename: str = "",
    source: str = "identity.api",
    matcher: AssetMatcher | None,
    require_match: bool = True,
    emit_events: bool = True,
) -> ImportStats:
    settings = get_identity_settings()
    stats = ImportStats()
    try:
        parsed = parse_bytes(
            data,
            filename=filename,
            max_files=settings.stealer_max_files,
            max_uncompressed_mb=settings.stealer_max_uncompressed_mb,
        )
    except ValueError:
        stats.ignored += 1
        return stats

    for cred in parsed:
        draft = parsed_to_draft(cred, source)
        draft.require_match = require_match
        row, status = await store_exposure(session, tenant_id, draft, matcher)
        if status == "ignored":
            stats.ignored += 1
            continue
        if status == "duplicate":
            stats.duplicates += 1
            continue
        stats.exposures_created += 1
        stats.matched += 1
        if emit_events:
            stats.events.append(build_event(row, source=source))
    return stats


async def store_and_process(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    draft: ExposureDraft,
    matcher: AssetMatcher | None,
) -> tuple[IdentityExposure | None, Any]:
    """Store an exposure and run the pipeline, publishing finding changes."""
    row, status = await store_exposure(session, tenant_id, draft, matcher)
    if status != "created" or row is None:
        return row, None
    ev = build_event(row)
    result = await process_event(session, tenant_id, ev, matcher)
    if result.finding_id:
        row.finding_id = result.finding_id
    await commit_and_publish_changes(session, tenant_id, [result])
    return row, result


def hudsonrock_domain_draft(aggregate: Any, source: str) -> ExposureDraft:
    evidence = (
        aggregate.as_evidence()
        if hasattr(aggregate, "as_evidence")
        else {
            "domain": getattr(aggregate, "domain", ""),
            "total_compromised": getattr(aggregate, "total", 0),
            "employees": getattr(aggregate, "employees", 0),
            "third_party": getattr(aggregate, "third_party", 0),
            "stealer_families": getattr(aggregate, "stealer_families", []),
        }
    )
    return ExposureDraft(
        category="infostealer-infection",
        source=source,
        require_match=True,
        observed_at=datetime.now(UTC),
        evidence={"hudsonrock": evidence},
    )


def exposure_out(row: IdentityExposure, *, reveal: bool = False) -> dict[str, Any]:
    from koopa.modules.identity.remediation import REMEDIATION

    out: dict[str, Any] = {
        "id": str(row.id),
        "category": row.category,
        "source": row.source,
        "email": row.email_masked,
        "username": row.username_masked,
        "password": row.password_masked or None,
        "password_meta": row.password_meta,
        "service_url": row.service_url,
        "service_domain": row.service_domain,
        "cookies": [
            {"name": c.get("name"), "expires_at": c.get("expires_at")} for c in row.cookies
        ],
        "has_live_cookie": row.has_live_cookie,
        "signals": row.signals,
        "matched_asset_id": str(row.matched_asset_id) if row.matched_asset_id else None,
        "finding_id": str(row.finding_id) if row.finding_id else None,
        "observed_at": row.observed_at.isoformat(),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "remediation": REMEDIATION.get(row.category),
    }
    if reveal:
        out["revealed"] = True
    return out
