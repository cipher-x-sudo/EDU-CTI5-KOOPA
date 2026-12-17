"""Email authentication checks (SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA) via DNS."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from koopa.modules.surface.settings import get_surface_settings

_SPF_LOOKUP_TYPES = ("include", "a", "mx", "ptr", "exists", "redirect")


@dataclass
class EmailAuditResult:
    domain: str
    issues: list[dict[str, Any]] = field(default_factory=list)
    records: dict[str, Any] = field(default_factory=dict)
    score: int = 100

    def add_issue(self, code: str, detail: str, severity: str = "medium") -> None:
        self.issues.append({"code": code, "detail": detail, "severity": severity})
        penalty = {"critical": 35, "high": 25, "medium": 15, "low": 5}.get(severity, 10)
        self.score = max(0, self.score - penalty)


@runtime_checkable
class DnsResolver(Protocol):
    def txt(self, name: str) -> list[str]: ...
    def cname(self, name: str) -> list[str]: ...


class FakeDns:
    """In-memory DNS for tests: ``records`` maps lowercase name → list of TXT strings."""

    def __init__(self, records: dict[str, list[str]] | None = None):
        self.records = {k.lower(): list(v) for k, v in (records or {}).items()}

    def txt(self, name: str) -> list[str]:
        return list(self.records.get(name.lower(), []))

    def cname(self, name: str) -> list[str]:
        return self.txt(name)


class DnspythonResolver:
    """Production resolver using dnspython."""

    def __init__(self, timeout: float = 5.0):
        import dns.resolver

        self._resolver = dns.resolver.Resolver()
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout

    def txt(self, name: str) -> list[str]:
        import dns.resolver

        try:
            answers = self._resolver.resolve(name, "TXT")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
            return []
        out: list[str] = []
        for rdata in answers:
            parts = [p.decode() if isinstance(p, bytes) else str(p) for p in rdata.strings]
            out.append("".join(parts))
        return out

    def cname(self, name: str) -> list[str]:
        import dns.resolver

        try:
            answers = self._resolver.resolve(name, "CNAME")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
            return []
        return [str(r.target).rstrip(".") for r in answers]


def _spf_lookup_count(record: str, resolver: DnsResolver, domain: str, depth: int = 0) -> int:
    if depth > 10:
        return 99
    count = 0
    for mech in record.split():
        mech = mech.lower()
        for kind in _SPF_LOOKUP_TYPES:
            if mech.startswith(kind):
                count += 1
        if mech.startswith("include:"):
            inc = mech.split(":", 1)[1]
            for txt in resolver.txt(inc):
                if txt.lower().startswith("v=spf1"):
                    count += _spf_lookup_count(txt, resolver, inc, depth + 1)
    return count


def audit_domain(domain: str, resolver: DnsResolver | None = None) -> EmailAuditResult:
    domain = domain.lower().strip().rstrip(".")
    settings = get_surface_settings()
    resolver = resolver or DnspythonResolver()
    result = EmailAuditResult(domain=domain)

    # SPF
    spf_txts = [t for t in resolver.txt(domain) if t.lower().startswith("v=spf1")]
    result.records["spf"] = spf_txts[0] if spf_txts else None
    if not spf_txts:
        result.add_issue("spf_missing", "No SPF TXT record at the apex", "high")
    else:
        spf = spf_txts[0]
        if "+all" in spf.replace(" ", ""):
            result.add_issue("spf_plus_all", "SPF ends with +all (allows any sender)", "critical")
        lookups = _spf_lookup_count(spf, resolver, domain)
        if lookups > settings.spf_max_lookups:
            result.add_issue(
                "spf_too_many_lookups",
                f"SPF requires {lookups} DNS lookups (limit {settings.spf_max_lookups})",
                "medium",
            )

    # DMARC
    dmarc_txts = [t for t in resolver.txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    result.records["dmarc"] = dmarc_txts[0] if dmarc_txts else None
    if not dmarc_txts:
        result.add_issue("dmarc_missing", "No DMARC record at _dmarc", "high")
    else:
        dmarc = dmarc_txts[0].lower()
        if re.search(r"\bp=none\b", dmarc):
            result.add_issue("dmarc_none", "DMARC policy is p=none", "medium")
        if "rua=" not in dmarc:
            result.add_issue("dmarc_no_rua", "DMARC has no rua aggregate address", "low")

    # DKIM (common selectors)
    dkim_found = []
    for sel in ("selector1", "selector2", "google", "k1", "s1", "default"):
        name = f"{sel}._domainkey.{domain}"
        txts = [t for t in resolver.txt(name) if "v=dkim1" in t.lower()]
        if txts:
            dkim_found.append(sel)
    result.records["dkim_selectors"] = dkim_found
    if not dkim_found:
        result.add_issue("dkim_not_found", "No DKIM on common selectors (optional check)", "low")

    # MTA-STS
    mta = [t for t in resolver.txt(f"_mta-sts.{domain}") if t.lower().startswith("v=sts")]
    result.records["mta_sts"] = mta[0] if mta else None
    if not mta:
        result.add_issue("mta_sts_missing", "MTA-STS TXT record not published", "low")

    # TLS-RPT
    tls_rpt = [t for t in resolver.txt(f"_smtp._tls.{domain}") if "v=tlsrpt" in t.lower()]
    result.records["tls_rpt"] = tls_rpt[0] if tls_rpt else None
    if not tls_rpt:
        result.add_issue("tls_rpt_missing", "TLS-RPT record not published", "low")

    # CAA
    caa = resolver.txt(domain)
    caa_recs = [t for t in caa if t.upper().startswith("CAA ") or t.lower().startswith("issue")]
    # dnspython returns CAA as separate type — for TXT-only FakeDns accept issue tags in TXT
    try:
        r = resolver if isinstance(resolver, DnspythonResolver) else None
        if r:
            answers = r._resolver.resolve(domain, "CAA")
            caa_recs = [str(x) for x in answers]
    except Exception:
        pass
    result.records["caa"] = caa_recs
    if not caa_recs:
        result.add_issue("caa_missing", "No CAA records at apex", "low")

    return result


def issues_to_signals(audit: EmailAuditResult) -> dict[str, Any]:
    signals: dict[str, Any] = {"email_score": audit.score}
    codes = {i["code"] for i in audit.issues}
    if "dmarc_none" in codes:
        signals["dmarc_none"] = True
    if "spf_missing" in codes:
        signals["spf_missing"] = True
    return signals
