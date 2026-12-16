"""Guarded liveness probes: SSRF on every hop, up/down/unknown outcomes.

DNS rebinding residual risk: each hop is resolved and checked immediately before the
request, but the address is not TCP-pinned (TLS to literal IPs breaks cert verify).
Between resolve and connect a resolver could flip to a private address; treat as
defence-in-depth, not a hard guarantee.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import socket
from typing import Any, Protocol
from urllib.parse import urljoin, urlparse

import httpx

from koopa.alerts.ssrf import UnsafeURL, validate_webhook_url
from koopa.config import get_settings

log = logging.getLogger("koopa.takedowns.liveness")

HOLD_STATUSES = frozenset(
    {
        "clienthold",
        "serverhold",
        "clientHold",
        "serverHold",
        "redemptionperiod",
        "pendingdelete",
    }
)
PARKED_MARKERS = (
    "domain is parked",
    "this domain is for sale",
    "buy this domain",
    "parked free",
    "godaddy parking",
    "sedoparking",
)


class HttpGetter(Protocol):
    async def get(self, url: str, *, headers: dict[str, str], timeout: float) -> httpx.Response: ...


class HttpxGetter:
    """GET without following redirects; no cookies."""

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client
        self._own = client is None

    async def get(self, url: str, *, headers: dict[str, str], timeout: float) -> httpx.Response:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                verify=True,
                cookies=httpx.Cookies(),
            )
            self._own = True
        return await self._client.get(url, headers=headers, follow_redirects=False)

    async def aclose(self) -> None:
        if self._own and self._client is not None:
            await self._client.aclose()


class RdapStatusClient(Protocol):
    async def domain_statuses(self, name: str) -> list[str]: ...


class HttpxRdapStatus:
    async def domain_statuses(self, name: str) -> list[str]:
        timeout = get_settings().takedown_rdap_timeout
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            r = await client.get(f"https://rdap.org/domain/{name}")
            r.raise_for_status()
            data = r.json()
        return [str(s) for s in (data.get("status") or [])]


def _headers() -> dict[str, str]:
    return {
        "User-Agent": get_settings().takedown_user_agent,
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    }


def _outcome(
    outcome: str,
    status: str,
    *,
    detail: str | None = None,
    title_hash: str | None = None,
) -> dict[str, Any]:
    return {
        "outcome": outcome,
        "status": status,
        "detail": detail,
        "title_hash": title_hash,
        # Legacy bool for callers that still check "up"
        "up": outcome == "up",
    }


def _is_nxdomain(exc: BaseException) -> bool:
    if isinstance(exc, socket.gaierror):
        # EAI_NONAME / Windows 11001 / Linux -2 etc.
        return getattr(exc, "errno", None) in (socket.EAI_NONAME, -2, 11001, 8)
    msg = str(exc).lower()
    return (
        "name or service not known" in msg
        or "nodename nor servname" in msg
        or "getaddrinfo failed" in msg
    )


def _is_conn_refused(exc: BaseException) -> bool:
    if isinstance(exc, ConnectionRefusedError):
        return True
    msg = str(exc).lower()
    return "connection refused" in msg or "actively refused" in msg


def _parked(text: str) -> bool:
    low = text.lower()
    return any(m in low for m in PARKED_MARKERS)


async def dns_lookup(host: str) -> tuple[str | None, str | None]:
    """Return (ip_or_none, error_kind) where error_kind is nxdomain|dns_fail|None."""
    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, host, None, type=socket.SOCK_STREAM)
        if not infos:
            return None, "dns_fail"
        return infos[0][4][0], None
    except OSError as exc:
        if _is_nxdomain(exc):
            return None, "nxdomain"
        return None, "dns_fail"


async def guarded_get(
    url: str,
    *,
    getter: HttpGetter | None = None,
    max_redirects: int | None = None,
) -> dict[str, Any]:
    """HTTP GET with SSRF validation on the initial URL and every redirect hop."""
    settings = get_settings()
    max_hops = max_redirects if max_redirects is not None else settings.takedown_max_redirects
    own = getter is None
    getter = getter or HttpxGetter()
    current = url.strip()
    try:
        for hop in range(max_hops + 1):
            try:
                safe = validate_webhook_url(current)
            except UnsafeURL as exc:
                return _outcome("unknown", "ssrf_blocked", detail=str(exc))

            try:
                resp = await getter.get(
                    safe,
                    headers=_headers(),
                    timeout=settings.takedown_liveness_timeout,
                )
            except httpx.TimeoutException as exc:
                return _outcome("unknown", "timeout", detail=str(exc))
            except httpx.ConnectError as exc:
                if _is_conn_refused(exc):
                    return _outcome("down", "conn_refused", detail=str(exc))
                if _is_nxdomain(exc):
                    return _outcome("down", "nxdomain", detail=str(exc))
                return _outcome("unknown", "connect_error", detail=str(exc))
            except httpx.HTTPError as exc:
                msg = str(exc).lower()
                if "certificate" in msg or "ssl" in msg or "tls" in msg:
                    return _outcome("unknown", "tls_error", detail=str(exc))
                if _is_conn_refused(exc):
                    return _outcome("down", "conn_refused", detail=str(exc))
                return _outcome("unknown", "http_error", detail=str(exc))

            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                if not loc:
                    return _outcome(
                        "unknown", f"http_{resp.status_code}", detail="missing Location"
                    )
                if hop >= max_hops:
                    return _outcome("unknown", "redirect_limit", detail=loc)
                current = urljoin(str(resp.url), loc)
                continue

            text = ""
            try:
                text = resp.text[:4000] if resp.text else ""
            except Exception:
                text = ""
            title_hash = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:16]

            if resp.status_code in (404, 410):
                return _outcome("down", f"http_{resp.status_code}", title_hash=title_hash)
            if resp.status_code >= 500:
                return _outcome("unknown", f"http_{resp.status_code}", title_hash=title_hash)
            if 200 <= resp.status_code < 400:
                if _parked(text):
                    return _outcome("down", "parked", title_hash=title_hash)
                return _outcome("up", f"http_{resp.status_code}", title_hash=title_hash)
            # 401/403/other 4xx → inconclusive
            return _outcome("unknown", f"http_{resp.status_code}", title_hash=title_hash)

        return _outcome("unknown", "redirect_limit")
    finally:
        if own and isinstance(getter, HttpxGetter):
            await getter.aclose()


async def check_rdap_hold(
    domain: str, *, rdap: RdapStatusClient | None = None
) -> dict[str, Any] | None:
    """Return a down outcome if RDAP shows a hold; None if not held / unavailable."""
    own = False
    if rdap is None:
        rdap = HttpxRdapStatus()
        own = True
    try:
        statuses = await rdap.domain_statuses(domain)
    except Exception as exc:
        log.debug("RDAP status check failed for %s: %s", domain, exc)
        return None
    finally:
        pass
    del own
    for s in statuses:
        if s in HOLD_STATUSES or s.lower() in {h.lower() for h in HOLD_STATUSES}:
            return _outcome("down", "rdap_hold", detail=",".join(statuses))
    return None


def _host_of(target: str) -> str:
    if "://" in target:
        return (urlparse(target).hostname or "").lower()
    return target.split("/", 1)[0].lower().rstrip(".")


async def check_liveness(
    target: str,
    *,
    getter: HttpGetter | None = None,
    rdap: RdapStatusClient | None = None,
) -> dict[str, Any]:
    """Classify target as up, down, or unknown without storing response bodies."""
    host = _host_of(target)
    if not host:
        return _outcome("unknown", "bad_target", detail="empty host")

    ip, dns_err = await dns_lookup(host)
    if dns_err == "nxdomain":
        return _outcome("down", "nxdomain", detail=host)
    if dns_err == "dns_fail" and "://" not in target:
        return _outcome("unknown", "dns_fail", detail=host)

    # Registrar hold (domain targets)
    if "://" not in target or target_type_is_domain_like(target):
        domain = host[4:] if host.startswith("www.") else host
        held = await check_rdap_hold(domain, rdap=rdap)
        if held is not None:
            return held

    urls: list[str] = []
    if "://" in target:
        urls.append(target)
    else:
        # Domain-only: DNS alone is not "up" — probe https then http
        urls.extend([f"https://{host}/", f"http://{host}/"])

    last_unknown: dict[str, Any] | None = None
    for u in urls:
        # http may be disabled by SSRF settings; treat as unknown and try next
        result = await guarded_get(u, getter=getter)
        if result["outcome"] == "up":
            return result
        if result["outcome"] == "down":
            return result
        last_unknown = result

    if last_unknown:
        return last_unknown
    if ip:
        return _outcome("unknown", "no_http_probe", detail=f"resolved {ip}")
    return _outcome("unknown", "dns_fail", detail=host)


def target_type_is_domain_like(target: str) -> bool:
    if "://" in target:
        return False
    return "." in target
