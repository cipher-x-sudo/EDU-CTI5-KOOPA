"""Screenshot capture through an optional browser service (Playwright), with an SSRF guard."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

import httpx

from koopa.modules.triage.settings import TriageSettings, get_triage_settings


class ScreenshotError(RuntimeError):
    pass


async def _assert_public(host: str) -> None:
    try:
        ip = ipaddress.ip_address(host)
        addrs = [ip]
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, None, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise ScreenshotError(f"cannot resolve {host}") from exc
        addrs = []
        for info in infos:
            try:
                addrs.append(ipaddress.ip_address(info[4][0]))
            except ValueError:
                continue
    if not addrs or any(not a.is_global for a in addrs):
        raise ScreenshotError(f"refusing non-public host: {host}")


async def capture_screenshot(
    url: str,
    *,
    settings: TriageSettings | None = None,
    timeout: float = 30.0,
) -> bytes:
    settings = settings or get_triage_settings()
    service = settings.screenshot_url.strip().rstrip("/")
    if not service:
        raise ScreenshotError(
            "screenshot service not configured "
            "(set KOOPA_SCREENSHOT_URL; compose --profile browser)"
        )
    raw = url.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScreenshotError("only http(s) URLs can be captured")
    await _assert_public(parts.hostname)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(f"{service}/shot", json={"url": raw})
    except httpx.HTTPError as exc:
        raise ScreenshotError(
            f"screenshot service request failed: {type(exc).__name__}: {exc}"
        ) from exc
    if resp.status_code >= 400:
        raise ScreenshotError(f"screenshot service HTTP {resp.status_code}: {resp.text[:200]}")
    if not resp.content.startswith(b"\x89PNG"):
        raise ScreenshotError("screenshot service returned non-PNG content")
    return resp.content
