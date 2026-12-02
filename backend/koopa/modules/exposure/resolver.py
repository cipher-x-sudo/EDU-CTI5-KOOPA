"""DNS resolution behind an interface.

``DnsPythonResolver`` queries A/AAAA/MX/NS with dnspython's async resolver; ``FakeResolver``
answers from a dict and is used in tests. ``resolve_many`` runs lookups concurrently with a
bound on in-flight queries.
"""

import asyncio
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

RECORD_TYPES = ("A", "AAAA", "MX", "NS")

# Name servers of domain-parking services: a lookalike parked there is less urgent.
PARKING_NS = (
    "sedoparking.com",
    "parkingcrew.net",
    "bodis.com",
    "above.com",
    "parklogic.com",
    "dan.com",
    "afternic.com",
    "parking.reg.ru",
    "namebrightdns.com",
    "uniregistrymarket.link",
    "huge-domains.com",
)


@dataclass
class DnsResult:
    domain: str
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    status: str = "ok"  # ok | nxdomain | noanswer | timeout | error
    error: str | None = None

    @property
    def registered(self) -> bool:
        """True when the name has any of the queried records (it is registered and delegated)."""
        return bool(self.a or self.aaaa or self.mx or self.ns)

    @property
    def live(self) -> bool:
        return bool(self.a or self.aaaa)

    @property
    def parked(self) -> bool:
        return any(n == p or n.endswith("." + p) for n in self.ns for p in PARKING_NS)

    def records(self) -> dict[str, list[str]]:
        return {"A": self.a, "AAAA": self.aaaa, "MX": self.mx, "NS": self.ns}


@runtime_checkable
class Resolver(Protocol):
    async def resolve(self, domain: str) -> DnsResult: ...


class FakeResolver:
    """In-memory resolver: ``{"example.com": {"A": [...], "MX": [...]}}``; others are NXDOMAIN."""

    def __init__(self, zones: Mapping[str, Mapping[str, Sequence[str]]] | None = None):
        self.zones = {k.lower().rstrip("."): dict(v) for k, v in (zones or {}).items()}
        self.queries: list[str] = []

    async def resolve(self, domain: str) -> DnsResult:
        name = domain.lower().rstrip(".")
        self.queries.append(name)
        zone = self.zones.get(name)
        if zone is None:
            return DnsResult(name, status="nxdomain")
        return DnsResult(
            name,
            a=list(zone.get("A", [])),
            aaaa=list(zone.get("AAAA", [])),
            mx=[m.lower().rstrip(".") for m in zone.get("MX", [])],
            ns=[n.lower().rstrip(".") for n in zone.get("NS", [])],
        )


class DnsPythonResolver:
    """Async resolver on dnspython. ``nameservers`` overrides the system configuration."""

    def __init__(
        self,
        nameservers: Iterable[str] | None = None,
        timeout: float = 3.0,
        lifetime: float | None = None,
    ):
        import dns.asyncresolver  # optional dependency (extra "exposure")

        self._resolver = dns.asyncresolver.Resolver(configure=not nameservers)
        if nameservers:
            self._resolver.nameservers = list(nameservers)
        self._resolver.timeout = timeout
        self._resolver.lifetime = lifetime or timeout * 2
        self._resolver.cache = None

    async def _query(self, name: str, rdtype: str) -> tuple[list[str], str | None]:
        import dns.exception
        import dns.resolver

        try:
            answer = await self._resolver.resolve(name, rdtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return [], "nxdomain"
        except dns.resolver.NoAnswer:
            return [], "noanswer"
        except dns.resolver.NoNameservers:
            return [], "error:servfail"
        except dns.exception.Timeout:
            return [], "timeout"
        except dns.exception.DNSException as exc:
            return [], f"error:{type(exc).__name__}"
        if answer.rrset is None:
            return [], "noanswer"
        out = []
        for rr in answer:
            if rdtype == "MX":
                out.append(str(rr.exchange).lower().rstrip("."))
            elif rdtype == "NS":
                out.append(str(rr.target).lower().rstrip("."))
            else:
                out.append(rr.to_text())
        return sorted(set(out)), None

    async def resolve(self, domain: str) -> DnsResult:
        name = domain.lower().rstrip(".")
        result = DnsResult(name)
        # A first: NXDOMAIN there means the name does not exist; skip the other lookups.
        a, err = await self._query(name, "A")
        if err == "nxdomain":
            result.status = "nxdomain"
            return result
        result.a = a
        others = await asyncio.gather(*(self._query(name, t) for t in ("AAAA", "MX", "NS")))
        result.aaaa, result.mx, result.ns = (r for r, _ in others)
        errors = [e for e in [err, *(e for _, e in others)] if e and e != "noanswer"]
        if not result.registered:
            result.status = errors[0].split(":")[0] if errors else "noanswer"
            result.error = errors[0] if errors else None
        return result


async def resolve_many(
    resolver: Resolver, domains: Iterable[str], concurrency: int = 50
) -> AsyncIterator[DnsResult]:
    """Resolve ``domains`` with at most ``concurrency`` lookups in flight.

    Results are yielded in input order (in batches), so callers stay deterministic.
    """
    concurrency = max(1, concurrency)
    sem = asyncio.Semaphore(concurrency)

    async def one(d: str) -> DnsResult:
        async with sem:
            try:
                return await resolver.resolve(d)
            except Exception as exc:  # a broken lookup must not stop the scan
                return DnsResult(d, status="error", error=f"{type(exc).__name__}: {exc}")

    batch: list[str] = []
    batch_size = concurrency * 4
    for d in domains:
        batch.append(d)
        if len(batch) >= batch_size:
            for r in await asyncio.gather(*(one(x) for x in batch)):
                yield r
            batch = []
    if batch:
        for r in await asyncio.gather(*(one(x) for x in batch)):
            yield r


def build_resolver(config: Mapping[str, Any]) -> Resolver:
    """Default resolver from collector config / module settings."""
    return DnsPythonResolver(
        nameservers=config.get("dns_nameservers") or None,
        timeout=float(config.get("dns_timeout", 3.0)),
    )
