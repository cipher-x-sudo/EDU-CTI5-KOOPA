"""Minimal client for Lacus (github.com/ail-project/lacus, BSD-3): capture a page over Tor.

Lacus routes .onion URLs through its configured Tor proxy (deploy/lacus/generic.json).
API: POST /enqueue -> uuid; GET /capture_status/<uuid> (-1 unknown, 0 queued, 1 done,
2 ongoing); GET /capture_result/<uuid> -> {png (base64), html, last_redirected_url, error}.
"""

from __future__ import annotations

import asyncio
import base64
import time
from dataclasses import dataclass

import httpx

DONE = 1
UNKNOWN = -1


class LacusBusy(Exception):
    """Lacus did not finish in time (queue or load), which says nothing about the page."""


class LacusError(Exception):
    pass


@dataclass
class Capture:
    png: bytes | None
    html: str | None
    final_url: str | None


class LacusClient:
    def __init__(
        self,
        url: str,
        *,
        timeout: float = 240.0,
        poll: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.poll = poll
        self.client = client

    async def capture(self, target: str) -> Capture:
        try:
            if self.client is not None:
                return await self._capture(self.client, target)
            async with httpx.AsyncClient(timeout=30) as c:
                return await self._capture(c, target)
        except httpx.TransportError as exc:  # Lacus down/slow, not the page
            raise LacusBusy(f"Lacus not reachable: {type(exc).__name__}") from exc

    async def _wait_for_room(self, c: httpx.AsyncClient, deadline: float) -> None:
        # Lacus keeps running captures their caller gave up on; enqueueing on top of a
        # full queue only grows it, so wait until it has room.
        while True:
            r = await c.get(f"{self.url}/lacus_status")
            if r.status_code != 200:
                return
            st = r.json()
            if st.get("enqueued_captures", 0) < 2 * st.get("max_concurrent_captures", 1):
                return
            if time.monotonic() > deadline:
                raise LacusBusy("Lacus queue full")
            await asyncio.sleep(self.poll)

    async def _capture(self, c: httpx.AsyncClient, target: str) -> Capture:
        deadline = time.monotonic() + self.timeout
        await self._wait_for_room(c, deadline)
        r = await c.post(
            f"{self.url}/enqueue",
            json={"url": target, "with_screenshot": True, "general_timeout_in_sec": 120},
        )
        r.raise_for_status()
        uuid = r.json()
        if not isinstance(uuid, str):
            raise LacusError(f"unexpected enqueue reply: {str(uuid)[:100]}")
        while True:
            status = (await c.get(f"{self.url}/capture_status/{uuid}")).json()
            if status == DONE:
                break
            if status == UNKNOWN:
                raise LacusBusy("capture lost by Lacus")
            if time.monotonic() > deadline:
                raise LacusBusy(f"capture not done after {self.timeout:.0f}s")
            await asyncio.sleep(self.poll)
        res = (await c.get(f"{self.url}/capture_result/{uuid}")).json()
        if res.get("error") and not (res.get("png") or res.get("html")):
            raise LacusError(str(res["error"])[:300])
        png = base64.b64decode(res["png"]) if res.get("png") else None
        return Capture(png=png, html=res.get("html"), final_url=res.get("last_redirected_url"))
