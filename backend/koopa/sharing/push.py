"""Optional MISP push (off by default; mocked in tests)."""

from __future__ import annotations

import logging
import uuid
from typing import Any, Protocol

import httpx

from koopa.alerts.crypto import decrypt_secret, encrypt_secret
from koopa.alerts.ssrf import UnsafeURL, validate_webhook_url
from koopa.sharing.misp import build_misp_event
from koopa.sharing.query import FindingBundle
from koopa.sharing.settings import get_sharing_settings

log = logging.getLogger("koopa.sharing.push")


class MispClient(Protocol):
    async def add_event(self, event: dict[str, Any]) -> dict[str, Any]: ...
    async def get_event_by_uuid(self, event_uuid: str) -> dict[str, Any] | None: ...
    async def update_event(self, event_id: str, event: dict[str, Any]) -> dict[str, Any]: ...


class HttpxMispClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        verify_ssl: bool = True,
        timeout: float | None = None,
        client: httpx.AsyncClient | None = None,
    ):
        self.base = base_url.rstrip("/")
        self.api_key = api_key
        self.verify_ssl = verify_ssl
        self.timeout = timeout or get_sharing_settings().misp_http_timeout
        self._client = client
        self._own = client is None

    async def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self.timeout,
                verify=self.verify_ssl,
                headers={
                    "Authorization": self.api_key,
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                follow_redirects=True,
            )
        return self._client

    async def aclose(self) -> None:
        if self._own and self._client is not None:
            await self._client.aclose()

    async def add_event(self, event: dict[str, Any]) -> dict[str, Any]:
        http = await self._http()
        r = await http.post(f"{self.base}/events", json=event)
        r.raise_for_status()
        return r.json()

    async def get_event_by_uuid(self, event_uuid: str) -> dict[str, Any] | None:
        http = await self._http()
        r = await http.get(f"{self.base}/events/restSearch", params={"eventid": event_uuid})
        if r.status_code == 404:
            return None
        r.raise_for_status()
        data = r.json()
        # restSearch shapes vary; accept direct Event or response list
        if isinstance(data, dict) and data.get("Event"):
            return data
        if isinstance(data, dict) and data.get("response"):
            resp = data["response"]
            if isinstance(resp, list) and resp:
                return resp[0] if isinstance(resp[0], dict) else None
        return None

    async def update_event(self, event_id: str, event: dict[str, Any]) -> dict[str, Any]:
        http = await self._http()
        r = await http.put(f"{self.base}/events/{event_id}", json=event)
        r.raise_for_status()
        return r.json()


class FakeMispClient:
    """In-memory MISP for tests (idempotent on Event.uuid)."""

    def __init__(self) -> None:
        self.by_uuid: dict[str, dict[str, Any]] = {}
        self.calls: list[str] = []

    async def add_event(self, event: dict[str, Any]) -> dict[str, Any]:
        self.calls.append("add")
        ev = event.get("Event") or event
        uid = ev["uuid"]
        if uid in self.by_uuid:
            return self.by_uuid[uid]
        stored = {"Event": {**ev, "id": str(len(self.by_uuid) + 1)}}
        self.by_uuid[uid] = stored
        return stored

    async def get_event_by_uuid(self, event_uuid: str) -> dict[str, Any] | None:
        self.calls.append("get")
        return self.by_uuid.get(event_uuid)

    async def update_event(self, event_id: str, event: dict[str, Any]) -> dict[str, Any]:
        self.calls.append("update")
        ev = event.get("Event") or event
        uid = ev["uuid"]
        stored = {"Event": {**ev, "id": event_id}}
        self.by_uuid[uid] = stored
        return stored


def encrypt_misp_key(plain: str) -> str:
    return encrypt_secret(plain)


def decrypt_misp_key(token: str) -> str:
    return decrypt_secret(token)


def misp_api_key(tenant_settings: dict[str, Any] | None, misp_url: str) -> str | None:
    """The workspace's own key, else the server key when pushing to the server's MISP."""
    token = ((tenant_settings or {}).get("sharing_secrets") or {}).get("misp_api_key")
    if token:
        return decrypt_misp_key(token)
    server = get_sharing_settings()
    if server.misp_api_key and misp_url and misp_url == server.misp_url:
        return server.misp_api_key
    return None


async def push_misp_event(
    *,
    misp_url: str,
    api_key: str,
    bundles: list[FindingBundle],
    tenant_id: uuid.UUID,
    tenant_name: str,
    default_tlp: str,
    verify_ssl: bool = True,
    client: MispClient | None = None,
) -> dict[str, Any]:
    """Create or update today's MISP event (idempotent via deterministic uuid)."""
    if client is None and not get_sharing_settings().misp_push_enabled:
        raise RuntimeError("MISP push is disabled (KOOPA_SHARING_MISP_PUSH_ENABLED=false)")

    # Injected clients (tests) skip live SSRF DNS checks.
    if client is None:
        try:
            validate_webhook_url(misp_url)
        except UnsafeURL as exc:
            raise ValueError(f"MISP URL rejected: {exc}") from exc

    event = build_misp_event(
        bundles,
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        default_tlp=default_tlp,
    )
    event_uuid = event["Event"]["uuid"]
    own = False
    if client is None:
        client = HttpxMispClient(misp_url, api_key, verify_ssl=verify_ssl)
        own = True
    try:
        existing = await client.get_event_by_uuid(event_uuid)
        if existing and (existing.get("Event") or {}).get("id"):
            eid = str(existing["Event"]["id"])
            result = await client.update_event(eid, event)
            return {"action": "updated", "uuid": event_uuid, "result": result}
        result = await client.add_event(event)
        return {"action": "created", "uuid": event_uuid, "result": result}
    finally:
        if own and isinstance(client, HttpxMispClient):
            await client.aclose()
