"""Precision matching of dark-web victim names/domains against tenant assets."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from koopa.core.models.enums import AssetType
from koopa.core.pipeline.matcher import AssetMatcher, AssetRef, Match
from koopa.core.pipeline.normalize import domain_parts
from koopa.core.pipeline.textmatch import similarity, skeleton

# Short / generic tokens that must not match alone.
STOP_WORDS = frozenset(
    {
        "bank",
        "ltd",
        "limited",
        "inc",
        "corp",
        "corporation",
        "group",
        "holdings",
        "solutions",
        "services",
        "the",
        "and",
        "of",
        "co",
        "company",
        "plc",
        "sa",
        "ag",
        "gmbh",
        "demo",  # alone too weak; "Demo Bank" still matches as full phrase
    }
)

CONF_DOMAIN = 0.95
CONF_EXACT_NAME = 0.80
CONF_ALIAS = 0.60
CONF_FUZZY_MAX = 0.40


@dataclass(frozen=True)
class VictimMatch:
    asset: AssetRef
    kind: str  # domain | exact-name | alias | fuzzy
    confidence: float
    detail: dict[str, Any]
    category_hint: str  # ransomware-victim | vendor-breach | …

    @property
    def is_vendor(self) -> bool:
        return self.asset.type == AssetType.VENDOR.value


def _norm_name(value: str) -> str:
    return re.sub(r"[\s\-_.]+", " ", value.casefold()).strip()


def _tokens(value: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", value.casefold()) if t]


def _word_boundary(haystack: str, needle: str) -> bool:
    """True when ``needle`` appears as a whole-word / whole-phrase in ``haystack``."""
    if not needle or not haystack:
        return False
    h = _norm_name(haystack)
    n = _norm_name(needle)
    if not n:
        return False
    # Exact equality is strongest.
    if h == n:
        return True
    # Compact form: "DemoBank" vs "demo bank"
    if re.sub(r"\s+", "", h) == re.sub(r"\s+", "", n):
        return True
    pat = r"(?:^|[^a-z0-9])" + re.escape(n).replace(r"\ ", r"[\s\-_.]+") + r"(?:[^a-z0-9]|$)"
    return re.search(pat, h) is not None


def _strip_www(host: str) -> str:
    h = host.lower().strip().rstrip(".")
    return h[4:] if h.startswith("www.") else h


def _domain_equal(a: str, b: str) -> bool:
    """Equal host or same eTLD+1 when both have a real public suffix.

    Synthetic hosts like ``democloud.example.invalid`` share a broken
    ``registered_domain`` of ``invalid`` under offline tldextract — compare full
    hostnames in that case so vendor domains do not collide.
    """
    ha, hb = _strip_www(a), _strip_www(b)
    if ha == hb:
        return True
    da, db = domain_parts(ha), domain_parts(hb)
    ra, rb = da.get("registered_domain") or "", db.get("registered_domain") or ""
    if not (ra and rb and ra == rb):
        return False
    # Require a real suffix so ``*.invalid`` / bare labels never merge unrelated hosts.
    return bool(da.get("suffix") and db.get("suffix"))


def match_victim(
    matcher: AssetMatcher,
    *,
    victim_name: str = "",
    victim_domain: str | None = None,
    min_confidence: float = 0.6,
) -> VictimMatch | None:
    """Return the best asset match, or ``None`` when confidence is below threshold.

    Confidence scale:
    * domain exact / registrable — 0.95
    * exact brand/vendor name (word-boundary) — 0.80
    * alias (word-boundary) — 0.60
    * fuzzy name ≤ 0.40 and only with domain corroboration; otherwise dropped
    """
    candidates: list[VictimMatch] = []
    assets = list(matcher.assets.values())

    # --- domain (strongest) ---
    if victim_domain:
        vd = victim_domain.lower().strip()
        for asset in assets:
            if asset.type == AssetType.DOMAIN.value and _domain_equal(asset.value, vd):
                candidates.append(
                    VictimMatch(
                        asset,
                        "domain",
                        CONF_DOMAIN,
                        {"domain": vd, "asset_domain": asset.value},
                        "ransomware-victim",
                    )
                )
            if asset.type == AssetType.EMAIL_DOMAIN.value and _domain_equal(asset.value, vd):
                candidates.append(
                    VictimMatch(
                        asset,
                        "domain",
                        CONF_DOMAIN,
                        {"domain": vd},
                        "ransomware-victim",
                    )
                )
            if asset.type == AssetType.VENDOR.value:
                for d in (asset.attributes or {}).get("domains") or []:
                    if _domain_equal(str(d), vd):
                        candidates.append(
                            VictimMatch(
                                asset,
                                "domain",
                                CONF_DOMAIN,
                                {"domain": vd, "vendor_domain": str(d)},
                                "vendor-breach",
                            )
                        )

    name = victim_name.strip()
    if name:
        for asset in assets:
            if asset.type not in (
                AssetType.BRAND.value,
                AssetType.VENDOR.value,
                AssetType.KEYWORD.value,
            ):
                continue
            hint = "vendor-breach" if asset.type == AssetType.VENDOR.value else "ransomware-victim"
            # Exact value
            if _word_boundary(name, asset.value) or _word_boundary(asset.value, name):
                # Reject stop-word-only short tokens unless full phrase equals
                toks = _tokens(asset.value)
                if (
                    len(toks) == 1
                    and toks[0] in STOP_WORDS
                    and _norm_name(name) != _norm_name(asset.value)
                ):
                    pass
                else:
                    # Guard: "HBL" must not match "HBLX Logistics"
                    if _is_prefix_false_positive(asset.value, name):
                        pass
                    else:
                        candidates.append(
                            VictimMatch(
                                asset,
                                "exact-name",
                                CONF_EXACT_NAME,
                                {"name": name, "asset": asset.value},
                                hint,
                            )
                        )
            # Aliases (brand / vendor)
            for alias in (asset.attributes or {}).get("aliases") or []:
                alias = str(alias).strip()
                if not alias:
                    continue
                if _word_boundary(name, alias) or _word_boundary(alias, name):
                    if _is_prefix_false_positive(alias, name):
                        continue
                    candidates.append(
                        VictimMatch(
                            asset,
                            "alias",
                            CONF_ALIAS,
                            {"name": name, "alias": alias},
                            hint,
                        )
                    )

        # Fuzzy only with domain corroboration (same asset already domain-matched)
        domain_asset_ids = {c.asset.id for c in candidates if c.kind == "domain"}
        if domain_asset_ids:
            for asset in assets:
                if asset.id not in domain_asset_ids:
                    continue
                score = _fuzzy_score(name, asset.value)
                for alias in (asset.attributes or {}).get("aliases") or []:
                    score = max(score, _fuzzy_score(name, str(alias)))
                if 0 < score <= CONF_FUZZY_MAX:
                    hint = (
                        "vendor-breach"
                        if asset.type == AssetType.VENDOR.value
                        else "ransomware-victim"
                    )
                    candidates.append(
                        VictimMatch(
                            asset,
                            "fuzzy",
                            score,
                            {"name": name, "fuzzy": score},
                            hint,
                        )
                    )

    if not candidates:
        return None
    best = max(candidates, key=lambda c: (c.confidence, 1 if c.kind == "domain" else 0))
    if best.confidence < min_confidence:
        return None
    return best


def _is_prefix_false_positive(needle: str, haystack: str) -> bool:
    """``HBL`` vs ``HBLX``, ``DemoBank`` vs ``DemoBanking`` — not multi-word phrases.

    Multi-word needles (``Habib Bank`` in ``Habib Bank Limited``) rely on word-boundary
    matching only; compacting them would false-reject legitimate extensions.
    """
    n_toks = _tokens(needle)
    if len(n_toks) != 1:
        return False
    n = n_toks[0]
    if not n:
        return False
    return any(t.startswith(n) and len(t) > len(n) for t in _tokens(haystack))


def _fuzzy_score(a: str, b: str) -> float:
    sa, sb = skeleton(_norm_name(a)), skeleton(_norm_name(b))
    if len(sa) < 4 or len(sb) < 4:
        return 0.0
    sim = similarity(sa, sb)
    if sim < 0.85:
        return 0.0
    # Cap fuzzy at CONF_FUZZY_MAX
    return min(CONF_FUZZY_MAX, round(sim * 0.45, 3))


def to_pipeline_match(vm: VictimMatch) -> Match:
    return Match(vm.asset, vm.kind, vm.confidence, vm.detail)
