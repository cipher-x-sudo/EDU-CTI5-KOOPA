"""Helpers over the Asset Registry snapshot a collector receives (``CollectorContext.assets``)."""

import re
import uuid
from collections.abc import Iterable
from typing import Any

from koopa.core.models.enums import AssetType
from koopa.core.pipeline.matcher import AssetMatcher, AssetRef
from koopa.core.pipeline.normalize import domain_parts
from koopa.modules.exposure.permutations import to_ascii


def asset_refs(assets: Iterable[dict[str, Any]]) -> list[AssetRef]:
    out = []
    for a in assets:
        try:
            aid = a["id"] if isinstance(a["id"], uuid.UUID) else uuid.UUID(str(a["id"]))
        except (KeyError, ValueError):
            continue
        out.append(
            AssetRef(
                aid,
                str(a.get("type", "")),
                str(a.get("value", "")),
                int(a.get("criticality") or 3),
                dict(a.get("attributes") or {}),
            )
        )
    return out


def build_matcher(assets: Iterable[dict[str, Any]], threshold: float = 0.80) -> AssetMatcher:
    return AssetMatcher(asset_refs(assets), threshold)


def registered_domain(name: str) -> str | None:
    """ASCII registered domain of a hostname, or ``None`` if it is not a valid name."""
    enc = to_ascii(str(name))
    if enc is None:
        return None
    return domain_parts(enc[0])["registered_domain"] or None


def official_domains(assets: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Domain assets (``type == "domain"``), each with its ASCII ``registered`` domain."""
    out = []
    for a in assets:
        if a.get("type") != AssetType.DOMAIN:
            continue
        reg = registered_domain(str(a.get("value", "")))
        if reg:
            out.append({**a, "registered": reg})
    return out


def owned_domains(assets: Iterable[dict[str, Any]]) -> set[str]:
    """Registered domains the tenant owns (domain, email-domain and vendor assets)."""
    names: list[str] = []
    for a in assets:
        t = a.get("type")
        if t in (AssetType.DOMAIN, AssetType.EMAIL_DOMAIN):
            names.append(str(a.get("value", "")))
        elif t == AssetType.VENDOR:
            names.extend(str(d) for d in (a.get("attributes") or {}).get("domains", []))
    return {reg for n in names if (reg := registered_domain(n))}


def brand_terms(assets: Iterable[dict[str, Any]]) -> list[str]:
    """Words that identify the tenant's brand: names, aliases, keywords, domain labels."""
    terms: list[str] = []
    for a in assets:
        t, attrs = a.get("type"), a.get("attributes") or {}
        value = str(a.get("value", ""))
        if t == AssetType.BRAND:
            terms += [value, *attrs.get("aliases", []), *attrs.get("keywords", [])]
        elif t == AssetType.KEYWORD:
            terms.append(value)
        elif t == AssetType.DOMAIN:
            enc = to_ascii(value)
            if enc:
                terms.append(domain_parts(enc[0])["label"])
    out: list[str] = []
    for term in terms:
        norm = re.sub(r"\s+", " ", str(term)).strip().casefold()
        if len(norm) >= 3 and norm not in out:
            out.append(norm)
    return out
