"""Matching observations against a tenant's Asset Registry.

The matcher answers: "does this observable concern something the tenant protects,
how, and how sure are we?" It is built once per tenant from the asset list and is
pure (no I/O), so it can be cached and unit-tested.
"""

import contextlib
import ipaddress
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

from koopa.core.models.enums import AssetType, EntityType
from koopa.core.pipeline.normalize import InvalidObservable, domain_parts, normalize_phone
from koopa.core.pipeline.textmatch import AhoCorasick, damerau_levenshtein, similarity, skeleton


@dataclass(frozen=True)
class AssetRef:
    id: uuid.UUID
    type: str
    value: str
    criticality: int = 3
    attributes: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)


@dataclass
class Match:
    asset: AssetRef
    kind: str  # official | exact | homoglyph | typosquat | tld-swap | combosquat | keyword | ...
    score: float  # 0..1 confidence that the observable targets this asset
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def is_official(self) -> bool:
        return self.kind == "official"

    def as_dict(self) -> dict[str, Any]:
        return {
            "asset_id": str(self.asset.id),
            "asset_type": self.asset.type,
            "asset_value": self.asset.value,
            "kind": self.kind,
            "score": round(self.score, 3),
            **self.detail,
        }


@dataclass
class _DomainRef:
    asset: AssetRef
    registered: str
    label: str
    label_skel: str
    suffix: str


class AssetMatcher:
    def __init__(self, assets: list[AssetRef], domain_threshold: float = 0.80):
        self.assets = {a.id: a for a in assets}
        self.domain_threshold = domain_threshold
        self._domains: list[_DomainRef] = []
        self._brand_terms: dict[str, AssetRef] = {}  # skeleton term -> asset
        self._keywords: dict[str, AssetRef] = {}  # casefolded keyword -> asset
        self._email_domains: dict[str, AssetRef] = {}
        self._networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, AssetRef]] = []
        self._phones: dict[str, AssetRef] = {}
        self._apps: dict[str, AssetRef] = {}
        self._socials: dict[str, AssetRef] = {}
        for a in assets:
            self._index(a)
        self._ac = AhoCorasick(list(self._keywords))

    # ------------------------------------------------------------------ indexing

    def _add_domain(self, host: str, asset: AssetRef) -> None:
        parts = domain_parts(host.lower().strip().rstrip("."))
        if not parts["label"]:
            return
        self._domains.append(
            _DomainRef(
                asset,
                parts["registered_domain"],
                parts["label"],
                skeleton(parts["label"]),
                parts["suffix"],
            )
        )
        self._add_brand_term(parts["label"], asset)

    def _add_brand_term(self, term: str, asset: AssetRef) -> None:
        compact = re.sub(r"[\s\-_.]+", "", term.casefold())
        if len(compact) >= 3:
            self._brand_terms.setdefault(skeleton(compact), asset)

    def _add_keyword(self, term: str, asset: AssetRef) -> None:
        t = term.casefold().strip()
        if len(t) >= 3:
            self._keywords.setdefault(t, asset)

    def _index(self, a: AssetRef) -> None:
        attrs = a.attributes or {}
        t = a.type
        if t == AssetType.DOMAIN:
            self._add_domain(a.value, a)
            self._email_domains[a.value.lower()] = a
        elif t == AssetType.BRAND:
            for term in [a.value, *attrs.get("aliases", [])]:
                self._add_brand_term(term, a)
                self._add_keyword(term, a)
            for kw in attrs.get("keywords", []):
                self._add_keyword(kw, a)
        elif t in (AssetType.KEYWORD, AssetType.PERSON):
            self._add_keyword(a.value, a)
        elif t == AssetType.VENDOR:
            self._add_keyword(a.value, a)
            for d in attrs.get("domains", []):
                self._email_domains[d.lower()] = a
        elif t == AssetType.EMAIL_DOMAIN:
            self._email_domains[a.value.lower()] = a
        elif t == AssetType.IP_RANGE:
            with contextlib.suppress(ValueError):
                self._networks.append((ipaddress.ip_network(a.value, strict=False), a))
        elif t == AssetType.PHONE_NUMBER:
            with contextlib.suppress(InvalidObservable):
                self._phones[normalize_phone(a.value)] = a
        elif t == AssetType.MOBILE_APP:
            self._apps[a.value.lower()] = a
            for term in attrs.get("names", []):
                self._add_keyword(term, a)
        elif t == AssetType.SOCIAL_ACCOUNT:
            self._socials[a.value.lower().lstrip("@")] = a

    # ------------------------------------------------------------------ matching

    def match(self, type_: EntityType, value: str, attributes: dict[str, Any]) -> Match | None:
        handler = {
            EntityType.DOMAIN: self._match_domain,
            EntityType.URL: self._match_url,
            EntityType.EMAIL: self._match_email,
            EntityType.IPV4: self._match_ip,
            EntityType.IPV6: self._match_ip,
            EntityType.PHONE: self._match_phone,
            EntityType.MOBILE_APP: self._match_app,
            EntityType.SOCIAL_PROFILE: self._match_social,
        }.get(type_)
        result = handler(value, attributes) if handler else None
        return result or self.match_text(value)

    def match_text(self, text: str) -> Match | None:
        if not text or not self._keywords:
            return None
        folded = text.casefold()
        best: Match | None = None
        for start, kw in self._ac.search(folded):
            end = start + len(kw)
            # short keywords must stand alone as a word
            if len(kw) < 5 and (
                (start > 0 and folded[start - 1].isalnum())
                or (end < len(folded) and folded[end].isalnum())
            ):
                continue
            m = Match(self._keywords[kw], "keyword", 0.6 if len(kw) < 5 else 0.7, {"keyword": kw})
            if best is None or len(kw) > len(best.detail["keyword"]):
                best = m
        return best

    def _match_domain(self, host: str, attrs: dict[str, Any]) -> Match | None:
        parts = {k: attrs.get(k) for k in ("subdomain", "label", "suffix", "registered_domain")}
        if not parts["label"]:
            parts = domain_parts(host)
        label, registered = parts["label"] or "", parts["registered_domain"] or host
        label_u = attrs.get("unicode", host).split(".")[0] if attrs.get("idn") else label
        label_skel = skeleton(label_u)
        best: Match | None = None

        def consider(m: Match) -> None:
            nonlocal best
            if best is None or m.score > best.score:
                best = m

        for d in self._domains:
            if registered == d.registered:
                return Match(d.asset, "official", 1.0, {"official_domain": d.registered})
            if label == d.label:
                consider(Match(d.asset, "tld-swap", 0.95, {"official_domain": d.registered}))
                continue
            if label_skel == d.label_skel:
                consider(Match(d.asset, "homoglyph", 0.97, {"official_domain": d.registered}))
                continue
            sim = similarity(label_skel, d.label_skel)
            if sim >= self.domain_threshold and len(d.label) >= 4:
                consider(
                    Match(
                        d.asset,
                        "typosquat",
                        round(sim, 3),
                        {
                            "official_domain": d.registered,
                            "edit_distance": damerau_levenshtein(label_skel, d.label_skel),
                        },
                    )
                )

        # combosquatting / subdomain abuse: brand term inside the hostname
        host_tokens = re.split(r"[.\-_]+", skeleton(attrs.get("unicode", host)))
        compact_label = re.sub(r"[\-_]+", "", label_skel)
        for term, asset in self._brand_terms.items():
            if term in host_tokens:
                consider(Match(asset, "combosquat", 0.88, {"brand_term": term}))
            elif len(term) >= 4 and term in compact_label:
                consider(Match(asset, "combosquat", 0.80, {"brand_term": term}))
        return best

    def _match_url(self, url: str, attrs: dict[str, Any]) -> Match | None:
        host = attrs.get("host", "")
        m = None
        if host and not attrs.get("host_is_ip"):
            m = self._match_domain(host, {})
        if m and m.is_official:
            return m
        text_m = self.match_text(url)
        if m and text_m and text_m.score > m.score:
            return text_m
        return m or text_m

    def _match_email(self, email: str, attrs: dict[str, Any]) -> Match | None:
        domain = attrs.get("domain") or email.split("@")[-1]
        a = self._email_domains.get(domain)
        if a:
            kind = "vendor-account" if a.type == AssetType.VENDOR else "corporate-account"
            return Match(a, kind, 0.95, {"email_domain": domain})
        m = self._match_domain(domain, {})
        if m and not m.is_official:
            return Match(m.asset, "lookalike-email-domain", m.score * 0.95, m.detail)
        return None

    def _match_ip(self, ip: str, attrs: dict[str, Any]) -> Match | None:
        addr = ipaddress.ip_address(ip)
        for net, a in self._networks:
            if addr.version == net.version and addr in net:
                return Match(a, "in-range", 1.0, {"network": str(net)})
        return None

    def _match_phone(self, phone: str, attrs: dict[str, Any]) -> Match | None:
        if phone in self._phones:
            return Match(self._phones[phone], "official-number", 0.9, {"number": phone})
        digits = phone.lstrip("+")
        for official, a in self._phones.items():
            od = official.lstrip("+")
            if len(od) >= 6 and damerau_levenshtein(digits[-len(od) :], od) == 1:
                return Match(a, "lookalike-number", 0.75, {"official_number": official})
        return None

    def _match_app(self, package: str, attrs: dict[str, Any]) -> Match | None:
        pkg = package.lower()
        cert = (attrs.get("signing_cert_sha256") or "").lower().replace(":", "")
        if pkg in self._apps:
            a = self._apps[pkg]
            official_cert = (a.attributes.get("signing_cert_sha256") or "").lower().replace(":", "")
            if official_cert and cert and cert != official_cert:
                return Match(a, "repackaged-app", 0.97, {"official_package": pkg})
            return Match(a, "official", 1.0, {"official_package": pkg})
        for official, a in self._apps.items():
            if similarity(pkg, official) >= self.domain_threshold:
                return Match(
                    a,
                    "lookalike-app",
                    round(similarity(pkg, official), 3),
                    {"official_package": official},
                )
        name = attrs.get("name", "")
        return self.match_text(name) if name else None

    def _match_social(self, handle: str, attrs: dict[str, Any]) -> Match | None:
        h = handle.lower().lstrip("@")
        if h in self._socials:
            return Match(self._socials[h], "official", 1.0, {})
        hs = skeleton(re.sub(r"[\W_]+", "", h))
        for term, asset in self._brand_terms.items():
            if term in hs:
                return Match(asset, "impersonation", 0.75, {"brand_term": term})
        return None
