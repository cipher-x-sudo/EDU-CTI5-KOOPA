"""IOC and TTP extraction from free text and threat reports (pure, no LLM).

``extract(text)`` returns the indicators found in ``text``:

* network: URLs, domains, IPv4/IPv6 addresses, e-mail addresses
* files: MD5 / SHA-1 / SHA-256 / SHA-512 hashes and file names
* vulnerabilities and techniques: CVE IDs, MITRE ATT&CK technique IDs (``T1566``, ``T1566.001``)
* payments: Bitcoin (base58check and bech32, checksums verified) and Ethereum addresses

Defanged forms (``hxxp``, ``[.]``, ``(.)``, ``[dot]``, ``[@]``, ``[at]``, ``[:]`` ...) are refanged
first. Noise is dropped: allowlisted common domains (configurable), private/reserved IPs,
version numbers that look like IPs, file names whose extension is also a TLD (``invoice.zip``
unless it was written defanged) and degenerate hashes. Every value that has a KOOPA entity
type is normalised through the core ``normalize()``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

from koopa.core.models.enums import EntityType
from koopa.core.pipeline.normalize import InvalidObservable, domain_parts, normalize


class IocType(StrEnum):
    URL = "url"
    DOMAIN = "domain"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    FILENAME = "filename"
    CVE = "cve"
    ATTACK_TECHNIQUE = "attack-technique"
    BTC = "btc-address"
    ETH = "eth-address"


ENTITY_TYPE: dict[IocType, EntityType | None] = {
    IocType.URL: EntityType.URL,
    IocType.DOMAIN: EntityType.DOMAIN,
    IocType.IPV4: EntityType.IPV4,
    IocType.IPV6: EntityType.IPV6,
    IocType.EMAIL: EntityType.EMAIL,
    IocType.MD5: EntityType.FILE,
    IocType.SHA1: EntityType.FILE,
    IocType.SHA256: EntityType.FILE,
    IocType.SHA512: EntityType.FILE,
    IocType.CVE: EntityType.VULNERABILITY,
    IocType.ATTACK_TECHNIQUE: EntityType.ATTACK_PATTERN,
    # no core entity type (yet): kept in the extraction and in STIX, not sent to the graph
    IocType.FILENAME: None,
    IocType.BTC: None,
    IocType.ETH: None,
}

HASH_TYPES = {IocType.MD5, IocType.SHA1, IocType.SHA256, IocType.SHA512}
OBSERVABLE_TYPES = set(IocType) - {IocType.CVE, IocType.ATTACK_TECHNIQUE}

# Well-known domains that appear in almost every report (vendor links, references, CDNs).
# Matched on the registered domain, so subdomains are covered too.
DEFAULT_ALLOWLIST: frozenset[str] = frozenset(
    {
        "microsoft.com",
        "windows.com",
        "windowsupdate.com",
        "office.com",
        "office365.com",
        "live.com",
        "microsoftonline.com",
        "azure.com",
        "bing.com",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "youtube.com",
        "apple.com",
        "icloud.com",
        "amazon.com",
        "amazonaws.com",
        "cloudflare.com",
        "akamai.net",
        "akamaihd.net",
        "facebook.com",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "github.com",
        "githubusercontent.com",
        "mozilla.org",
        "wikipedia.org",
        "mitre.org",
        "nist.gov",
        "cisa.gov",
        "virustotal.com",
        "example.com",
        "example.org",
        "example.net",
        "w3.org",
        "schema.org",
        "adobe.com",
        "oracle.com",
        "java.com",
    }
)

# File extensions that are also top-level domains: ``invoice.zip`` is a file unless it was
# written defanged (``invoice[.]zip``) or has a subdomain.
AMBIGUOUS_EXTENSIONS = frozenset({"zip", "mov", "sh", "py", "pl", "rs", "md", "ps", "so", "one"})

FILE_EXTENSIONS = (
    "exe|dll|sys|scr|cpl|ocx|msi|msp|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|"
    "jar|apk|ipa|dmg|pkg|elf|bin|so|sh|py|pl|rb|php|asp|aspx|jsp|iso|img|vhd|vhdx|"
    "zip|rar|7z|gz|tgz|tar|cab|doc|docx|docm|dot|dotm|xls|xlsx|xlsm|xlsb|ppt|pptx|pptm|"
    "rtf|pdf|one|chm|inf|reg|tmp|dat|md|txt|log|csv|json|xml|html|htm|cfg|ini|conf|lock"
)

# ---------------------------------------------------------------- refanging

_DOT = r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}|\[\s*\.\s*\]|\\\."
_INVISIBLE = "[\\u200b\\u200c\\u200d\\u2060\\ufeff]"
# (pattern, replacement): a string, or a function of the matched text
_REFANG_RULES: list[tuple[str, Any]] = [
    (_INVISIBLE, ""),
    (r"\bh(?:xx|\*\*)p(?=s?\b)", "http"),
    (r"\bfxp\b", "ftp"),
    (r"\[\s*://\s*\]|\[:\]//|\[:/{2}\]|:\\/\\/", "://"),
    (r"\[:\]", ":"),
    (r"\[/\]", "/"),
    (_DOT, "."),
    (r"\[@\]|\(@\)|\{@\}|\[at\]|\(at\)|\{at\}", "@"),
]
_REFANG = re.compile(
    "|".join(f"(?P<r{i}>{pattern})" for i, (pattern, _) in enumerate(_REFANG_RULES)), re.I
)


def refang_with_mask(text: str) -> tuple[str, list[bool]]:
    """Refanged text and, per character, whether it was produced by a refang substitution."""
    out: list[str] = []
    mask: list[bool] = []
    pos = 0
    for m in _REFANG.finditer(text):
        out.append(text[pos : m.start()])
        mask.extend([False] * (m.start() - pos))
        repl = _REFANG_RULES[int(m.lastgroup[1:])][1]  # type: ignore[index]
        out.append(repl)
        mask.extend([bool(repl)] * len(repl))
        pos = m.end()
    out.append(text[pos:])
    mask.extend([False] * (len(text) - pos))
    return "".join(out), mask


def refang(text: str) -> str:
    """Undo common defanging so indicators can be matched."""
    return refang_with_mask(text)[0]


# ---------------------------------------------------------------- patterns

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`{}|\\^]+", re.I)
_EMAIL = re.compile(
    r"(?<![\w.+-])[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b",
    re.I,
)
_DOMAIN = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:xn--[a-z0-9-]{2,59}|[a-z]{2,63})\b(?![.-]?\w)",
    re.I,
)
_IPV4 = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?!\.?\d)(?![\w-])"
)
_IPV6 = re.compile(
    r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?![\w:])", re.I
)
_HASHES = [
    (IocType.SHA512, re.compile(r"(?<![0-9a-f])[0-9a-f]{128}(?![0-9a-f])", re.I)),
    (IocType.SHA256, re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", re.I)),
    (IocType.SHA1, re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", re.I)),
    (IocType.MD5, re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])", re.I)),
]
_CVE = re.compile(r"\bCVE[-_ ]?(\d{4})[-_ ](\d{4,7})\b", re.I)
_TECHNIQUE = re.compile(r"(?<![\w.])T(1\d{3})(?:\.(\d{3}))?(?!\w|\.\d)")
_ETH = re.compile(r"(?<![0-9a-z])0x[0-9a-f]{40}(?![0-9a-z])", re.I)
_BTC_LEGACY = re.compile(r"(?<![0-9A-Za-z])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![0-9A-Za-z])")
_BTC_BECH32 = re.compile(r"(?<![0-9a-z])bc1[02-9ac-hj-np-z]{11,71}(?![0-9a-z])", re.I)
_FILENAME = re.compile(
    r"(?<![\w.\-/\\@])[\w][\w\-]{0,120}(?:\.[\w\-]{1,60}){0,3}\.(?:"
    + FILE_EXTENSIONS
    + r")(?![\w-])",
    re.I,
)
_VERSION_PREFIX = re.compile(r"(?:\bv|\bver\.?|\bversion|\bbuild|\brelease|\bfirmware)\s*$", re.I)

_TRAILING = ".,;:!?)]}>'\""


# ---------------------------------------------------------------- checksums


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58check(addr: str) -> bool:
    n = 0
    for ch in addr:
        idx = _B58.find(ch)
        if idx < 0:
            return False
        n = n * 58 + idx
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    if len(raw) != 25:
        return False
    payload, checksum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum


_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: Iterable[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def _bech32_valid(addr: str) -> bool:
    addr = addr.lower()
    hrp, _, data = addr.rpartition("1")
    if hrp != "bc" or len(data) < 7:
        return False
    try:
        values = [_BECH32.index(c) for c in data]
    except ValueError:
        return False
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    # 1 = bech32 (segwit v0), 0x2bc830a3 = bech32m (taproot)
    return _bech32_polymod(expanded + values) in (1, 0x2BC830A3)


# ---------------------------------------------------------------- results


@dataclass
class Ioc:
    type: IocType
    value: str  # canonical value (normalised when the core knows the type)
    key: str  # dedupe identity (the core's normalised key)
    entity_type: EntityType | None
    defanged: bool = False
    count: int = 1
    attributes: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "type": self.type.value,
            "value": self.value,
            "entity_type": self.entity_type.value if self.entity_type else None,
            "defanged": self.defanged,
            "count": self.count,
            **({"attributes": self.attributes} if self.attributes else {}),
        }


@dataclass
class Extraction:
    indicators: list[Ioc] = field(default_factory=list)

    @property
    def iocs(self) -> list[Ioc]:
        return [i for i in self.indicators if i.type in OBSERVABLE_TYPES]

    @property
    def ttps(self) -> list[Ioc]:
        return [i for i in self.indicators if i.type == IocType.ATTACK_TECHNIQUE]

    @property
    def cves(self) -> list[Ioc]:
        return [i for i in self.indicators if i.type == IocType.CVE]

    def of(self, *types: IocType) -> list[Ioc]:
        return [i for i in self.indicators if i.type in types]

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for i in self.indicators:
            out[i.type.value] = out.get(i.type.value, 0) + 1
        return out


@dataclass(frozen=True)
class ExtractOptions:
    allowlist: frozenset[str] = DEFAULT_ALLOWLIST
    include_private_ips: bool = False

    @classmethod
    def build(
        cls,
        extra_allowlist: Iterable[str] = (),
        use_default_allowlist: bool = True,
        include_private_ips: bool = False,
    ) -> ExtractOptions:
        base = set(DEFAULT_ALLOWLIST) if use_default_allowlist else set()
        base.update(d.strip().lower().rstrip(".") for d in extra_allowlist if d.strip())
        return cls(frozenset(base), include_private_ips)


# ---------------------------------------------------------------- extractor


class _Collector:
    def __init__(self, mask: list[bool], opts: ExtractOptions) -> None:
        self.mask = mask
        self.opts = opts
        self.found: dict[tuple[IocType, str], Ioc] = {}

    def defanged(self, start: int, end: int) -> bool:
        return any(self.mask[start:end])

    def add(
        self, type_: IocType, raw: str, *, defanged: bool = False, attrs: dict | None = None
    ) -> Ioc | None:
        entity_type = ENTITY_TYPE[type_]
        if entity_type is not None:
            try:
                value, key, _ = normalize(entity_type, raw)
            except InvalidObservable:
                return None
        else:
            value = key = raw
        existing = self.found.get((type_, key))
        if existing:
            existing.count += 1
            existing.defanged = existing.defanged or defanged
            return existing
        ioc = Ioc(type_, value, key, entity_type, defanged, 1, attrs or {})
        self.found[(type_, key)] = ioc
        return ioc

    def allowlisted(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        try:
            registered = domain_parts(host)["registered_domain"]
        except Exception:  # noqa: BLE001
            registered = host
        return host in self.opts.allowlist or registered in self.opts.allowlist

    def ip_ok(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if self.opts.include_private_ips:
            return not (ip.is_unspecified or ip.is_loopback or ip.is_multicast)
        return ip.is_global


def _mask(text: str, start: int, end: int) -> str:
    return text[:start] + " " * (end - start) + text[end:]


def _clean_url(url: str) -> str:
    while url and url[-1] in _TRAILING:
        if url[-1] == ")" and url.count("(") >= url.count(")"):
            break
        url = url[:-1]
    return url


def _host_of(url: str) -> str | None:
    m = re.match(r"(?i)^[a-z]+://(?:[^@/]*@)?(\[[^\]]+\]|[^:/?#]+)", url)
    return m.group(1).strip("[]") if m else None


def extract(text: str, options: ExtractOptions | None = None) -> Extraction:
    """Extract indicators from ``text``, grouped by kind, then in order of appearance."""
    opts = options or ExtractOptions()
    work, mask = refang_with_mask(text)
    c = _Collector(mask, opts)

    # 1. URLs (masked afterwards so their hosts and paths are not re-extracted)
    for m in list(_URL.finditer(work)):
        url = _clean_url(m.group(0))
        host = _host_of(url)
        if not host:
            continue
        work = _mask(work, m.start(), m.start() + len(url))
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None and not c.ip_ok(ip):
            continue
        if ip is None:
            parts = domain_parts(host.lower())
            if not parts["suffix"]:
                continue
            path = urlsplit(url).path
            if c.allowlisted(host) and path in ("", "/") and not urlsplit(url).query:
                continue
        c.add(IocType.URL, url, defanged=c.defanged(m.start(), m.start() + len(url)))

    # 2. e-mail addresses
    for m in list(_EMAIL.finditer(work)):
        email = m.group(0)
        domain = email.rsplit("@", 1)[1]
        work = _mask(work, m.start(), m.end())
        if not domain_parts(domain.lower())["suffix"] or c.allowlisted(domain):
            continue
        c.add(IocType.EMAIL, email, defanged=c.defanged(m.start(), m.end()))

    # 3. crypto addresses and hashes (before domains/IPs; long hex runs are masked)
    for m in list(_ETH.finditer(work)):
        work = _mask(work, m.start(), m.end())
        c.add(IocType.ETH, m.group(0).lower(), attrs={"currency": "ETH"})
    for type_, pattern in _HASHES:
        for m in list(pattern.finditer(work)):
            work = _mask(work, m.start(), m.end())
            h = m.group(0).lower()
            if len(set(h)) <= 2:  # 000…0, fff…f, placeholders
                continue
            c.add(type_, h)
    for m in list(_BTC_BECH32.finditer(work)):
        if _bech32_valid(m.group(0)):
            work = _mask(work, m.start(), m.end())
            c.add(IocType.BTC, m.group(0).lower(), attrs={"currency": "BTC"})
    for m in list(_BTC_LEGACY.finditer(work)):
        if _base58check(m.group(0)):
            work = _mask(work, m.start(), m.end())
            c.add(IocType.BTC, m.group(0), attrs={"currency": "BTC"})

    # 4. CVEs and ATT&CK techniques
    for m in list(_CVE.finditer(work)):
        work = _mask(work, m.start(), m.end())
        c.add(IocType.CVE, f"CVE-{m.group(1)}-{m.group(2)}")
    for m in list(_TECHNIQUE.finditer(work)):
        work = _mask(work, m.start(), m.end())
        tid = f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")
        ioc = c.add(IocType.ATTACK_TECHNIQUE, tid)
        if ioc is not None:
            ioc.value = tid  # keep the canonical upper-case ID (the key is case-folded)
            name = technique_name(tid)
            if name:
                ioc.attributes["name"] = name

    # 5. IP addresses
    for m in list(_IPV4.finditer(work)):
        prefix = work[max(0, m.start() - 12) : m.start()]
        work = _mask(work, m.start(), m.end())
        if _VERSION_PREFIX.search(prefix):
            continue
        ip = ipaddress.ip_address(m.group(0))
        if c.ip_ok(ip):
            c.add(IocType.IPV4, m.group(0), defanged=c.defanged(m.start(), m.end()))
    for m in list(_IPV6.finditer(work)):
        raw = m.group(0)
        if raw.count(":") < 2 or not re.search(r"[0-9a-f]", raw, re.I):
            continue
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        work = _mask(work, m.start(), m.end())
        if c.ip_ok(ip):
            c.add(IocType.IPV6, raw, defanged=c.defanged(m.start(), m.end()))

    # 6. file names (ambiguous extensions stay domains when written defanged)
    for m in list(_FILENAME.finditer(work)):
        name = m.group(0)
        ext = name.rsplit(".", 1)[1].lower()
        if ext in AMBIGUOUS_EXTENSIONS and (c.defanged(m.start(), m.end()) or name.count(".") > 1):
            continue  # left for the domain pass
        work = _mask(work, m.start(), m.end())
        c.add(IocType.FILENAME, name)

    # 7. domains
    for m in list(_DOMAIN.finditer(work)):
        raw = m.group(0)
        host = raw.lower()
        parts = domain_parts(host)
        if not parts["suffix"] or not parts["label"]:
            continue
        defanged = c.defanged(m.start(), m.end())
        tld = raw.rsplit(".", 1)[1]
        if not defanged and tld != tld.lower():
            continue  # ASP.NET, System.IO: code, not a host
        if c.allowlisted(host):
            continue
        c.add(IocType.DOMAIN, host, defanged=defanged)

    return Extraction(list(c.found.values()))


# ---------------------------------------------------------------- ATT&CK names

# Names of frequently reported techniques (MITRE ATT&CK®, used under its terms of use).
# The LLM enrichment and the Detection module can supply the full catalogue.
TECHNIQUE_NAMES: dict[str, str] = {
    "T1003": "OS Credential Dumping",
    "T1005": "Data from Local System",
    "T1021": "Remote Services",
    "T1027": "Obfuscated Files or Information",
    "T1036": "Masquerading",
    "T1041": "Exfiltration Over C2 Channel",
    "T1047": "Windows Management Instrumentation",
    "T1053": "Scheduled Task/Job",
    "T1055": "Process Injection",
    "T1056": "Input Capture",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell",
    "T1059.003": "Windows Command Shell",
    "T1068": "Exploitation for Privilege Escalation",
    "T1070": "Indicator Removal",
    "T1071": "Application Layer Protocol",
    "T1071.001": "Web Protocols",
    "T1078": "Valid Accounts",
    "T1082": "System Information Discovery",
    "T1083": "File and Directory Discovery",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1112": "Modify Registry",
    "T1133": "External Remote Services",
    "T1189": "Drive-by Compromise",
    "T1190": "Exploit Public-Facing Application",
    "T1195": "Supply Chain Compromise",
    "T1204": "User Execution",
    "T1204.001": "Malicious Link",
    "T1204.002": "Malicious File",
    "T1218": "System Binary Proxy Execution",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1497": "Virtualization/Sandbox Evasion",
    "T1539": "Steal Web Session Cookie",
    "T1547": "Boot or Logon Autostart Execution",
    "T1547.001": "Registry Run Keys / Startup Folder",
    "T1555": "Credentials from Password Stores",
    "T1555.003": "Credentials from Web Browsers",
    "T1562": "Impair Defenses",
    "T1562.001": "Disable or Modify Tools",
    "T1566": "Phishing",
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link",
    "T1566.003": "Spearphishing via Service",
    "T1567": "Exfiltration Over Web Service",
    "T1573": "Encrypted Channel",
    "T1583": "Acquire Infrastructure",
    "T1583.001": "Domains",
    "T1584": "Compromise Infrastructure",
    "T1585": "Establish Accounts",
    "T1588": "Obtain Capabilities",
    "T1608": "Stage Capabilities",
    "T1656": "Impersonation",
}

TECHNIQUE_ID = re.compile(r"^T1\d{3}(?:\.\d{3})?$")


def technique_name(technique_id: str) -> str | None:
    return TECHNIQUE_NAMES.get(technique_id.upper())


def technique_url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.upper().replace(".", "/") + "/"
