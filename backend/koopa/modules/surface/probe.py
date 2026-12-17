"""HTTP probing: ProjectDiscovery httpx JSON + Python fallback with SSRF guard."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


class PrivateHostError(ValueError):
    """Resolved addresses include private / loopback / link-local IPs."""


def _looks_like_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _is_public_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        return False
    if ip in ipaddress.ip_network("169.254.0.0/16"):
        return False
    return not (ip.version == 6 and ip in ipaddress.ip_network("fd00::/8"))


async def assert_public_host(host: str, *, allow_private: bool = False) -> None:
    """Reject hosts that resolve to private/link-local/loopback addresses."""
    if allow_private:
        return
    try:
        ipaddress.ip_address(host)
        addrs = [host]
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, None, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise PrivateHostError(f"cannot resolve {host}: {exc}") from exc
        addrs = [str(i[4][0]) for i in infos]
    bad = [a for a in addrs if not _is_public_ip(a)]
    if bad or not addrs:
        raise PrivateHostError(f"refusing non-public address for {host}: {bad or 'none'}")


@dataclass
class ProbeResult:
    url: str
    host: str
    port: int | None = None
    scheme: str = "https"
    status_code: int | None = None
    title: str = ""
    server: str = ""
    technologies: list[str] = field(default_factory=list)
    tls: dict[str, Any] = field(default_factory=dict)
    redirect_chain: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


def parse_httpx_json(line: str | bytes | dict[str, Any]) -> ProbeResult | None:
    """Parse one httpx ``-json`` line."""
    if isinstance(line, bytes | str):
        line = line.strip()
        if not line:
            return None
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return None
    else:
        data = line
    if not isinstance(data, dict):
        return None
    url = str(data.get("url") or data.get("input") or "")
    if not url:
        return None
    if "://" not in url:
        url = f"https://{url}"
    parsed = urlparse(url)
    # Prefer URL/input hostname — httpx often puts the resolved IP in ``host``.
    host = str(parsed.hostname or data.get("input") or data.get("host") or "")
    if host and _looks_like_ip_literal(host):
        # Fall back to input URL host when ``host`` is an address.
        inp = str(data.get("input") or "")
        if "://" not in inp and inp:
            inp = f"https://{inp}"
        host = str(urlparse(inp).hostname or host)
    tech = data.get("tech") or data.get("technologies") or []
    if isinstance(tech, str):
        tech = [tech]
    chain = data.get("chain") or []
    redirects: list[str] = []
    if isinstance(chain, list):
        for item in chain:
            if isinstance(item, dict) and item.get("url"):
                redirects.append(str(item["url"]))
            elif isinstance(item, str):
                redirects.append(item)
    tls = data.get("tls") or {}
    tls_info: dict[str, Any] = {}
    if isinstance(tls, dict):
        tls_info = {
            "issuer": (tls.get("issuer_dn") or tls.get("issuer_org") or ""),
            "subject": tls.get("subject_dn") or "",
            "not_after": tls.get("not_after") or data.get("tls_not_after"),
            "expired": tls.get("expired"),
        }
    raw_port = data.get("port") if data.get("port") is not None else parsed.port
    try:
        port = int(raw_port) if raw_port is not None and str(raw_port).strip() != "" else None
    except (TypeError, ValueError):
        port = parsed.port
    raw_status = (
        data.get("status_code") if data.get("status_code") is not None else data.get("status-code")
    )
    try:
        status_code = int(raw_status) if raw_status is not None else None
    except (TypeError, ValueError):
        status_code = None
    return ProbeResult(
        url=url,
        host=host,
        port=port,
        scheme=parsed.scheme or "https",
        status_code=status_code,
        title=str(data.get("title") or "")[:512],
        server=str(data.get("webserver") or data.get("server") or "")[:256],
        technologies=[str(t) for t in tech][:50],
        tls=tls_info,
        redirect_chain=redirects,
        raw=data,
    )


class PythonHttpProbe:
    """Minimal GET probe when the httpx binary is unavailable."""

    def __init__(
        self,
        timeout: float = 12.0,
        user_agent: str = "KOOPA-surface-probe",
        *,
        allow_private: bool = False,
    ):
        self.timeout = timeout
        self.user_agent = user_agent
        self.allow_private = allow_private

    async def probe(self, url: str) -> ProbeResult:
        import httpx

        target = url if "://" in url else f"https://{url}"
        parsed = urlparse(target)
        host = parsed.hostname or url
        await assert_public_host(host, allow_private=self.allow_private)

        async def _guard(request: httpx.Request) -> None:
            await assert_public_host(request.url.host, allow_private=self.allow_private)

        async with httpx.AsyncClient(
            timeout=self.timeout,
            follow_redirects=True,
            max_redirects=8,
            headers={"user-agent": self.user_agent},
            event_hooks={"request": [_guard]},
        ) as client:
            resp = await client.get(target)
        title = ""
        ctype = resp.headers.get("content-type", "")
        if "text/html" in ctype and len(resp.content) < 500_000:
            m = re.search(r"<title[^>]*>([^<]{1,200})", resp.text, re.I)
            if m:
                title = m.group(1).strip()
        chain = [str(r.url) for r in resp.history] + [str(resp.url)]
        return ProbeResult(
            url=str(resp.url),
            host=host,
            port=parsed.port or (443 if resp.url.scheme == "https" else 80),
            scheme=resp.url.scheme,
            status_code=resp.status_code,
            title=title[:512],
            server=str(resp.headers.get("server", ""))[:256],
            redirect_chain=chain,
        )
