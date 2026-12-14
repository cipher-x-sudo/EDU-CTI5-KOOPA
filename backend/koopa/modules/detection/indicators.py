"""Indicators of compromise: typing, canonical values, allowlisting.

Values are normalised with the core's observable normalisation (the same canonical form the
graph uses), refanged first (``hxxp``, ``[.]``, ``(dot)``), and checked against an
allowlist: the tenant's own assets and popular platforms must never become a blocking rule.
"""

import ipaddress
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

from koopa.core.models.enums import EntityType, Severity
from koopa.core.pipeline.normalize import InvalidObservable, normalize


class IOCType(StrEnum):
    DOMAIN = "domain"
    URL = "url"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    EMAIL = "email"
    PHONE = "phone"
    WALLET = "wallet"
    STRING = "string"


HASH_TYPES = (IOCType.MD5, IOCType.SHA1, IOCType.SHA256)
IP_TYPES = (IOCType.IPV4, IOCType.IPV6)

SEVERITY_ORDER = {s.value: i for i, s in enumerate(Severity)}

_REFANG = [
    (re.compile(r"(?i)\bhxxp(s?)"), r"http\1"),
    (re.compile(r"(?i)\bh\*\*p(s?)"), r"http\1"),
    (re.compile(r"(?i)\bfxp\b"), "ftp"),
    (re.compile(r"(?i)\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}"), "."),
    (re.compile(r"(?i)\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)"), "@"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*://\s*\]"), "://"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
]

# Crypto wallet addresses (format check only; no checksum validation).
WALLET_PATTERNS: dict[str, re.Pattern[str]] = {
    "bitcoin": re.compile(r"^(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[ac-hj-np-z02-9]{11,71})$"),
    "ethereum": re.compile(r"^0x[0-9a-fA-F]{40}$"),
    "tron": re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$"),
    "litecoin": re.compile(r"^(?:[LM][a-km-zA-HJ-NP-Z1-9]{26,33}|ltc1[ac-hj-np-z02-9]{11,71})$"),
    "monero": re.compile(r"^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}$"),
}

MIN_STRING = 4
MAX_STRING = 512


def refang(value: str) -> str:
    v = value.strip()
    for pattern, repl in _REFANG:
        v = pattern.sub(repl, v)
    return v


def wallet_chain(value: str) -> str | None:
    return next((chain for chain, p in WALLET_PATTERNS.items() if p.match(value)), None)


@dataclass
class Indicator:
    type: IOCType
    value: str
    finding_ids: set[uuid.UUID] = field(default_factory=set)
    entity_ids: set[uuid.UUID] = field(default_factory=set)
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str]:
        return (self.type.value, self.value)


@dataclass
class Allowlist:
    """Values that must never become IOCs: the tenant's own assets and big platforms."""

    official_domains: set[str] = field(default_factory=set)  # tenant domains (+ subdomains)
    platform_domains: set[str] = field(default_factory=set)  # never as a domain IOC
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    drop_private_ips: bool = True

    @staticmethod
    def _under(host: str, domains: set[str]) -> str | None:
        parts = host.split(".")
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            if cand in domains:
                return cand
        return None

    def domain_reason(self, host: str) -> str | None:
        if d := self._under(host, self.official_domains):
            return f"tenant asset {d}"
        if d := self._under(host, self.platform_domains):
            return f"allowlisted platform {d}"
        return None

    def url_reason(self, host: str) -> str | None:
        if d := self._under(host, self.official_domains):
            return f"tenant asset {d}"
        return self.ip_reason(host) if _is_ip(host) else None

    def ip_reason(self, value: str) -> str | None:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        for net in self.networks:
            if ip.version == net.version and ip in net:
                return f"tenant network {net}"
        if self.drop_private_ips and not ip.is_global:
            return "non-public address"
        return None

    def email_reason(self, value: str) -> str | None:
        host = value.rsplit("@", 1)[-1]
        if d := self._under(host, self.official_domains):
            return f"tenant asset {d}"
        return None

    @classmethod
    def from_assets(
        cls,
        assets: Iterable[dict[str, Any]],
        platform_domains: Iterable[str] = (),
        drop_private_ips: bool = True,
    ) -> "Allowlist":
        official: set[str] = set()
        networks = []
        for a in assets:
            t, v = a.get("type"), str(a.get("value", "")).strip().lower()
            if t in ("domain", "email_domain"):
                official.add(v.rstrip("."))
            elif t == "vendor":
                vendor_domains = (a.get("attributes") or {}).get("domains", [])
                official.update(str(d).lower() for d in vendor_domains)
            elif t == "ip_range":
                try:
                    networks.append(ipaddress.ip_network(v, strict=False))
                except ValueError:
                    continue
        return cls(
            official_domains=official,
            platform_domains={d.lower() for d in platform_domains},
            networks=networks,
            drop_private_ips=drop_private_ips,
        )


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# entity types of the graph → how they become IOCs
ENTITY_IOC = {
    EntityType.DOMAIN.value: IOCType.DOMAIN,
    EntityType.URL.value: IOCType.URL,
    EntityType.IPV4.value: IOCType.IPV4,
    EntityType.IPV6.value: IOCType.IPV6,
    EntityType.FILE.value: None,  # by hash length
    EntityType.EMAIL.value: IOCType.EMAIL,
    EntityType.PHONE.value: IOCType.PHONE,
}


def canonical(type_: IOCType | str, raw: str) -> tuple[IOCType, str, dict[str, Any]]:
    """Canonical (type, value, attributes). Raises ``InvalidObservable``.

    ``hash`` (or ``file``) is accepted as a type: the algorithm is taken from the length.
    """
    t = str(type_).lower()
    value = refang(raw) if t not in ("string", "wallet") else raw
    if t in ("hash", "file", "md5", "sha1", "sha256"):
        v, _, attrs = normalize(EntityType.FILE, value)
        algo = {"MD5": IOCType.MD5, "SHA-1": IOCType.SHA1, "SHA-256": IOCType.SHA256}.get(
            attrs.get("hash_algorithm", "")
        )
        if algo is None:
            raise InvalidObservable(f"unsupported hash (md5, sha1, sha256 only): {raw!r}")
        if t in ("md5", "sha1", "sha256") and algo.value != t:
            raise InvalidObservable(f"not a {t} hash: {raw!r}")
        return algo, v, {}
    if t in ("ip", "ipv4", "ipv6"):
        try:
            ip = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise InvalidObservable(f"invalid ip: {raw!r}") from exc
        return (IOCType.IPV4 if ip.version == 4 else IOCType.IPV6), str(ip), {}
    if t == "domain":
        v, _, attrs = normalize(EntityType.DOMAIN, value.lower())
        return IOCType.DOMAIN, v, {"registered_domain": attrs.get("registered_domain")}
    if t == "url":
        v, _, attrs = normalize(EntityType.URL, value)
        return IOCType.URL, v, {"host": attrs.get("host")}
    if t == "email":
        v, _, attrs = normalize(EntityType.EMAIL, value)
        return IOCType.EMAIL, v, {}
    if t == "phone":
        v, _, _ = normalize(EntityType.PHONE, value)
        if len(v.lstrip("+")) < 7:
            raise InvalidObservable(f"phone number too short for a rule: {raw!r}")
        return IOCType.PHONE, v, {}
    if t == "wallet":
        v = value.strip()
        chain = wallet_chain(v)
        if chain is None:
            raise InvalidObservable(f"not a recognised crypto wallet address: {raw!r}")
        return IOCType.WALLET, v, {"chain": chain}
    if t == "string":
        v = value.strip("\r\n")
        if not MIN_STRING <= len(v) <= MAX_STRING:
            raise InvalidObservable(f"string must be {MIN_STRING}..{MAX_STRING} characters")
        return IOCType.STRING, v, {}
    raise InvalidObservable(f"unknown indicator type: {type_}")


@dataclass
class Rejected:
    type: str
    value: str
    reason: str

    def as_dict(self) -> dict[str, str]:
        return {"type": self.type, "value": self.value[:512], "reason": self.reason}


@dataclass
class IndicatorSet:
    """Indicators gathered for one generation scope, with what they came from."""

    allowlist: Allowlist = field(default_factory=Allowlist)
    items: dict[tuple[str, str], Indicator] = field(default_factory=dict)
    techniques: list[str] = field(default_factory=list)
    finding_ids: set[uuid.UUID] = field(default_factory=set)
    entity_ids: set[uuid.UUID] = field(default_factory=set)
    rejected: list[Rejected] = field(default_factory=list)
    excluded: list[Rejected] = field(default_factory=list)
    severity: str | None = None
    context: list[str] = field(default_factory=list)  # finding titles etc. for descriptions

    def add(
        self,
        type_: IOCType | str,
        raw: str,
        finding_id: uuid.UUID | None = None,
        entity_id: uuid.UUID | None = None,
    ) -> Indicator | None:
        try:
            t, value, attrs = canonical(type_, raw)
        except InvalidObservable as exc:
            self.rejected.append(Rejected(str(type_), str(raw), str(exc)))
            return None
        reason = self._excluded(t, value, attrs)
        if reason:
            if not any(e.value == value and e.type == t.value for e in self.excluded):
                self.excluded.append(Rejected(t.value, value, reason))
            return None
        ind = self.items.get((t.value, value))
        if ind is None:
            ind = self.items[(t.value, value)] = Indicator(t, value, attributes=attrs)
        if finding_id:
            ind.finding_ids.add(finding_id)
            self.finding_ids.add(finding_id)
        if entity_id:
            ind.entity_ids.add(entity_id)
            self.entity_ids.add(entity_id)
        return ind

    def _excluded(self, t: IOCType, value: str, attrs: dict[str, Any]) -> str | None:
        al = self.allowlist
        if t == IOCType.DOMAIN:
            return al.domain_reason(value)
        if t == IOCType.URL:
            return al.url_reason(str(attrs.get("host") or urlsplit(value).hostname or ""))
        if t in IP_TYPES:
            return al.ip_reason(value)
        if t == IOCType.EMAIL:
            return al.email_reason(value)
        return None

    def add_technique(self, technique_id: str) -> None:
        if technique_id not in self.techniques:
            self.techniques.append(technique_id)

    def raise_severity(self, severity: str | None) -> None:
        if severity in SEVERITY_ORDER and (
            self.severity is None or SEVERITY_ORDER[severity] > SEVERITY_ORDER[self.severity]
        ):
            self.severity = severity

    def of(self, *types: IOCType) -> list[Indicator]:
        """Indicators of the given types, sorted (deterministic rule content)."""
        return sorted(
            (i for i in self.items.values() if i.type in types),
            key=lambda i: (i.type.value, i.value),
        )

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for i in self.items.values():
            out[i.type.value] = out.get(i.type.value, 0) + 1
        return dict(sorted(out.items()))

    def __len__(self) -> int:
        return len(self.items)


def chunks[T](items: list[T], size: int) -> list[list[T]]:
    size = max(1, size)
    return [items[i : i + size] for i in range(0, len(items), size)] or []
