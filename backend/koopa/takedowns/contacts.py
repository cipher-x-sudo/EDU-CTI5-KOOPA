"""Abuse-contact discovery: RDAP (domain/IP) + static platform directory."""

from __future__ import annotations

import json
import logging
import socket
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

import httpx

from koopa.config import get_settings

log = logging.getLogger("koopa.takedowns.contacts")

_PLATFORMS_PATH = Path(__file__).parent / "data" / "platforms.json"
_RANK = {
    "registrar": 0,
    "hosting": 1,
    "platform": 2,
    "cert_authority": 3,
    "other": 4,
}


@dataclass
class AbuseContact:
    provider_kind: str
    provider_name: str
    abuse_contact: str  # email or form URL
    contact_source: str  # rdap | platform-directory | manual
    rank: int = 99
    notes: str = ""
    form_only: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class RdapClient(Protocol):
    async def domain(self, name: str) -> dict[str, Any]: ...
    async def ip(self, addr: str) -> dict[str, Any]: ...


class HttpxRdapClient:
    """Live RDAP via rdap.org bootstrap redirects."""

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client
        self._own = client is None

    async def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=get_settings().takedown_rdap_timeout,
                follow_redirects=True,
            )
        return self._client

    async def domain(self, name: str) -> dict[str, Any]:
        http = await self._http()
        r = await http.get(f"https://rdap.org/domain/{name}")
        r.raise_for_status()
        return r.json()

    async def ip(self, addr: str) -> dict[str, Any]:
        http = await self._http()
        r = await http.get(f"https://rdap.org/ip/{addr}")
        r.raise_for_status()
        return r.json()

    async def aclose(self) -> None:
        if self._own and self._client is not None:
            await self._client.aclose()


class StaticRdapClient:
    """Offline fixture map for tests: domain/ip → RDAP-like JSON."""

    def __init__(self, domains: dict[str, dict] | None = None, ips: dict[str, dict] | None = None):
        self.domains = domains or {}
        self.ips = ips or {}

    async def domain(self, name: str) -> dict[str, Any]:
        key = name.lower().rstrip(".")
        if key not in self.domains:
            raise LookupError(f"no fixture for domain {name}")
        return self.domains[key]

    async def ip(self, addr: str) -> dict[str, Any]:
        if addr not in self.ips:
            raise LookupError(f"no fixture for ip {addr}")
        return self.ips[addr]


def load_platforms() -> list[dict[str, Any]]:
    return json.loads(_PLATFORMS_PATH.read_text(encoding="utf-8"))


def _emails_from_vcard(entities: list[dict[str, Any]] | None) -> list[tuple[str, str]]:
    """Return (role, email) pairs from RDAP entities."""
    out: list[tuple[str, str]] = []
    for ent in entities or []:
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        vcard = ent.get("vcardArray")
        emails: list[str] = []
        name = ""
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if not isinstance(item, list) or len(item) < 4:
                    continue
                label = str(item[0]).lower()
                if label == "email":
                    emails.append(str(item[3]))
                if label == "fn":
                    name = str(item[3])
        for em in emails:
            role = "abuse" if "abuse" in roles else (roles[0] if roles else "other")
            out.append((f"{role}:{name or em}", em))
        for child in ent.get("entities") or []:
            out.extend(_emails_from_vcard([child]))
    return out


def parse_domain_rdap(payload: dict[str, Any]) -> list[AbuseContact]:
    contacts: list[AbuseContact] = []
    registrar_name = ""
    for ent in payload.get("entities") or []:
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2:
                for item in vcard[1]:
                    if isinstance(item, list) and item and item[0] == "fn":
                        registrar_name = str(item[3])
    for label, email in _emails_from_vcard(payload.get("entities")):
        kind = "registrar"
        if "abuse" in label.lower():
            contacts.append(
                AbuseContact(
                    provider_kind=kind,
                    provider_name=registrar_name or label.split(":")[-1],
                    abuse_contact=email,
                    contact_source="rdap",
                    rank=_RANK[kind],
                    notes="RDAP abuse/registrar contact",
                )
            )
        elif "registrar" in label.lower() or registrar_name:
            contacts.append(
                AbuseContact(
                    provider_kind=kind,
                    provider_name=registrar_name or label.split(":")[-1],
                    abuse_contact=email,
                    contact_source="rdap",
                    rank=_RANK[kind] + 1,
                    notes="RDAP registrar contact",
                )
            )
    # Deduplicate by email
    seen: set[str] = set()
    uniq: list[AbuseContact] = []
    for c in contacts:
        key = c.abuse_contact.lower()
        if key in seen:
            continue
        seen.add(key)
        uniq.append(c)
    return uniq


def parse_ip_rdap(payload: dict[str, Any]) -> list[AbuseContact]:
    name = str(payload.get("name") or payload.get("handle") or "hosting")
    contacts: list[AbuseContact] = []
    for _label, email in _emails_from_vcard(payload.get("entities")):
        contacts.append(
            AbuseContact(
                provider_kind="hosting",
                provider_name=name,
                abuse_contact=email,
                contact_source="rdap",
                rank=_RANK["hosting"],
                notes="RDAP IP network abuse/contact",
            )
        )
    seen: set[str] = set()
    out: list[AbuseContact] = []
    for c in contacts:
        if c.abuse_contact.lower() in seen:
            continue
        seen.add(c.abuse_contact.lower())
        out.append(c)
    return out


def platform_lookup(target: str, *, include_global: bool = True) -> list[AbuseContact]:
    host = _host_of(target)
    out: list[AbuseContact] = []
    for row in load_platforms():
        hosts = [h.lower() for h in (row.get("hosts") or [])]
        match = False
        if hosts and host:
            match = any(host == h or host.endswith("." + h) for h in hosts)
        elif include_global and not hosts:
            # Safe Browsing / SmartScreen — always offer as candidates for URLs
            match = bool(_looks_like_url(target) or host)
        if not match:
            continue
        email = row.get("abuse_email")
        form = row.get("form_url") or ""
        contact = email or form
        if not contact:
            continue
        out.append(
            AbuseContact(
                provider_kind=str(row.get("provider_kind") or "platform"),
                provider_name=str(row.get("name") or row.get("id")),
                abuse_contact=str(contact),
                contact_source="platform-directory",
                rank=_RANK.get(str(row.get("provider_kind") or "platform"), 9),
                notes=str(row.get("notes") or ""),
                form_only=not bool(email),
            )
        )
    return out


def _host_of(target: str) -> str:
    t = target.strip()
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    if "/" in t and not t.startswith("/"):
        return t.split("/", 1)[0].lower()
    return t.lower().rstrip(".")


def _looks_like_url(target: str) -> bool:
    return "://" in target or target.startswith("www.")


def _domain_of(target: str) -> str | None:
    """Hostname suitable for RDAP domain lookup (FQDN without www)."""
    host = _host_of(target)
    if not host or all(p.isdigit() for p in host.split(".")):
        return None
    if host.startswith("www."):
        host = host[4:]
    return host or None


async def resolve_ip(host: str) -> str | None:
    import asyncio

    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, host, None, type=socket.SOCK_STREAM)
        if infos:
            return infos[0][4][0]
    except OSError:
        return None
    return None


@dataclass
class DiscoveryResult:
    target: str
    target_type: str
    candidates: list[AbuseContact] = field(default_factory=list)

    def ranked(self) -> list[AbuseContact]:
        return sorted(self.candidates, key=lambda c: (c.rank, c.provider_name.lower()))


async def discover_contacts(
    target: str,
    target_type: str,
    *,
    rdap: RdapClient | None = None,
    resolve_host: bool = True,
) -> DiscoveryResult:
    """Return ranked abuse-contact candidates for a target."""
    own_rdap = False
    if rdap is None:
        rdap = HttpxRdapClient()
        own_rdap = True
    result = DiscoveryResult(target=target, target_type=target_type)
    try:
        result.candidates.extend(platform_lookup(target))
        domain = _domain_of(target)
        host = _host_of(target)
        if domain and target_type in ("domain", "url", "other"):
            try:
                payload = await rdap.domain(domain)
                result.candidates.extend(parse_domain_rdap(payload))
            except Exception as exc:
                log.info("RDAP domain lookup failed for %s: %s", domain, exc)
        if resolve_host and host and target_type in ("domain", "url", "other"):
            ip = await resolve_ip(host)
            if ip:
                try:
                    payload = await rdap.ip(ip)
                    result.candidates.extend(parse_ip_rdap(payload))
                except Exception as exc:
                    log.info("RDAP IP lookup failed for %s: %s", ip, exc)
    finally:
        if own_rdap and isinstance(rdap, HttpxRdapClient):
            await rdap.aclose()
    # Dedupe by abuse_contact
    seen: set[str] = set()
    uniq: list[AbuseContact] = []
    for c in result.ranked():
        key = c.abuse_contact.strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        uniq.append(c)
    result.candidates = uniq
    return result
