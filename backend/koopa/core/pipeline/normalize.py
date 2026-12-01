"""Canonical forms for observables.

``normalize`` returns ``(value, key, attributes)`` where ``key`` is the identity used for
deduplication in the graph. It raises ``InvalidObservable`` when a value cannot be parsed.
"""

import ipaddress
import re
import unicodedata
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import idna
import tldextract

from koopa.core.models.enums import EntityType

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_HEX = re.compile(r"^[0-9a-f]+$")
_HASH_LEN = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}


class InvalidObservable(ValueError):
    pass


def domain_parts(host: str) -> dict[str, str]:
    """Split an ASCII hostname into subdomain / registered domain / suffix."""
    ext = _extract(host)
    registered = ".".join(p for p in (ext.domain, ext.suffix) if p)
    return {
        "subdomain": ext.subdomain,
        "label": ext.domain,
        "suffix": ext.suffix,
        "registered_domain": registered,
    }


def _ascii_host(raw: str) -> tuple[str, str]:
    """Return (ascii, unicode) forms of a hostname."""
    host = raw.strip().rstrip(".")
    if not host or len(host) > 253:
        raise InvalidObservable(f"invalid hostname: {raw!r}")
    try:
        ascii_host = idna.encode(host, uts46=True).decode("ascii").lower()
    except idna.IDNAError as exc:
        raise InvalidObservable(f"invalid hostname: {raw!r}") from exc
    labels = ascii_host.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise InvalidObservable(f"invalid hostname: {raw!r}")
    try:
        unicode_host = idna.decode(ascii_host)
    except idna.IDNAError:
        unicode_host = ascii_host
    return ascii_host, unicode_host


def _domain(value: str) -> tuple[str, str, dict[str, Any]]:
    if "/" in value or "@" in value or " " in value.strip():
        raise InvalidObservable(f"not a bare domain: {value!r}")
    ascii_host, unicode_host = _ascii_host(value)
    attrs: dict[str, Any] = domain_parts(ascii_host)
    if unicode_host != ascii_host:
        attrs["unicode"] = unicode_host
        attrs["idn"] = True
    return ascii_host, ascii_host, attrs


def _url(value: str) -> tuple[str, str, dict[str, Any]]:
    raw = value.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    if parts.scheme.lower() not in {"http", "https", "ftp", "hxxp", "hxxps"} or not parts.hostname:
        raise InvalidObservable(f"invalid url: {value!r}")
    scheme = parts.scheme.lower().replace("hxxp", "http")
    try:
        host = str(ipaddress.ip_address(parts.hostname))
        is_ip = True
    except ValueError:
        host, _ = _ascii_host(parts.hostname)
        is_ip = False
    port = parts.port
    netloc = host if ":" not in host else f"[{host}]"
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"
    norm = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    return norm, norm, {"host": host, "host_is_ip": is_ip, "scheme": scheme}


def _ip(value: str, version: int) -> tuple[str, str, dict[str, Any]]:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise InvalidObservable(f"invalid ip: {value!r}") from exc
    if ip.version != version:
        raise InvalidObservable(f"expected IPv{version}: {value!r}")
    attrs = {"private": ip.is_private, "global": ip.is_global}
    return str(ip), str(ip), attrs


def _email(value: str) -> tuple[str, str, dict[str, Any]]:
    raw = value.strip()
    if raw.count("@") != 1:
        raise InvalidObservable(f"invalid email: {value!r}")
    local, host = raw.split("@")
    if not local or len(local) > 64 or " " in local:
        raise InvalidObservable(f"invalid email: {value!r}")
    ascii_host, _ = _ascii_host(host)
    norm = f"{local.lower()}@{ascii_host}"
    return norm, norm, {"domain": ascii_host, "local": local.lower()}


def normalize_phone(value: str, default_cc: str = "92") -> str:
    """E.164 form (``+<digits>``) when the country is known; national digits otherwise.

    Local Pakistani formats (``03xx...``) get +92. Short codes and UAN numbers
    (``111-111-425``) are kept as national digits.
    """
    raw = value.strip()
    digits = re.sub(r"\D", "", raw)
    if raw.startswith("+"):
        out = "+" + digits
    elif digits.startswith("00"):
        out = "+" + digits[2:]
    elif digits.startswith("0") and len(digits) >= 10:
        out = "+" + default_cc + digits[1:]
    elif len(digits) >= 11:
        out = "+" + digits
    else:
        out = digits
    if not 3 <= len(out.lstrip("+")) <= 15:
        raise InvalidObservable(f"invalid phone number: {value!r}")
    return out


def _phone(value: str) -> tuple[str, str, dict[str, Any]]:
    norm = normalize_phone(value)
    return norm, norm, {"e164": norm.startswith("+")}


def _hash(value: str) -> tuple[str, str, dict[str, Any]]:
    h = value.strip().lower().replace(":", "")
    if not _HEX.match(h) or len(h) not in _HASH_LEN:
        raise InvalidObservable(f"unsupported hash: {value!r}")
    algo = _HASH_LEN[len(h)]
    return h, f"{algo}:{h}", {"hash_algorithm": algo}


def _cert(value: str) -> tuple[str, str, dict[str, Any]]:
    h = value.strip().lower().replace(":", "")
    if not _HEX.match(h) or len(h) not in (40, 64):
        raise InvalidObservable(f"certificate must be a SHA-1/SHA-256 fingerprint: {value!r}")
    return h, h, {}


def _asn(value: str) -> tuple[str, str, dict[str, Any]]:
    m = re.fullmatch(r"(?i)\s*(?:AS)?\s*(\d{1,10})\s*", value)
    if not m:
        raise InvalidObservable(f"invalid ASN: {value!r}")
    asn = f"AS{int(m.group(1))}"
    return asn, asn, {"number": int(m.group(1))}


def collapse(text: str) -> str:
    """Case-folded, accent-free, whitespace-collapsed text."""
    text = unicodedata.normalize("NFKC", text).casefold()
    return re.sub(r"\s+", " ", text).strip()


def _generic(value: str) -> tuple[str, str, dict[str, Any]]:
    v = value.strip()
    if not v:
        raise InvalidObservable("empty value")
    return v, collapse(v)[:512], {}


_HANDLERS = {
    EntityType.DOMAIN: _domain,
    EntityType.URL: _url,
    EntityType.IPV4: lambda v: _ip(v, 4),
    EntityType.IPV6: lambda v: _ip(v, 6),
    EntityType.EMAIL: _email,
    EntityType.PHONE: _phone,
    EntityType.FILE: _hash,
    EntityType.CERT: _cert,
    EntityType.AUTONOMOUS_SYSTEM: _asn,
}


def normalize(type_: EntityType, value: str) -> tuple[str, str, dict[str, Any]]:
    handler = _HANDLERS.get(type_, _generic)
    value_n, key, attrs = handler(value)
    return value_n, key[:512], attrs
