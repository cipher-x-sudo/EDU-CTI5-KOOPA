"""CISA Known Exploited Vulnerabilities catalog (cached)."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from koopa.modules.surface.settings import SurfaceSettings, get_surface_settings

log = logging.getLogger("koopa.surface.kev")


@dataclass
class KevCatalog:
    fetched_at: float
    cves: dict[str, dict[str, Any]] = field(default_factory=dict)

    def in_kev(self, cve_id: str) -> bool:
        return cve_id.upper() in self.cves


def _cache_path(settings: SurfaceSettings) -> Path:
    return Path(settings.cache_dir) / "kev.json"


class FakeKevClient:
    """Test double with a fixed CVE set."""

    def __init__(self, cves: list[str] | None = None):
        self.cves = [c.upper() for c in (cves or ["CVE-2024-0001"])]

    async def fetch(self) -> KevCatalog:
        return KevCatalog(
            fetched_at=time.time(),
            cves={c: {"cveID": c} for c in self.cves},
        )


class KevClient:
    def __init__(self, settings: SurfaceSettings | None = None, client: Any | None = None):
        self.settings = settings or get_surface_settings()
        self._client = client

    def _stale(self, path: Path) -> bool:
        if not path.is_file():
            return True
        age_h = (time.time() - path.stat().st_mtime) / 3600
        return age_h > self.settings.kev_cache_hours

    def _load_disk(self, path: Path) -> KevCatalog | None:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        cves = {}
        for row in raw.get("vulnerabilities") or []:
            cid = str(row.get("cveID") or "").upper()
            if cid:
                cves[cid] = row
        return KevCatalog(fetched_at=path.stat().st_mtime, cves=cves)

    def _save(self, path: Path, body: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(body), encoding="utf-8")

    async def fetch(self, *, force: bool = False) -> KevCatalog:
        path = _cache_path(self.settings)
        if not force and not self._stale(path):
            cached = self._load_disk(path)
            if cached:
                return cached
        import httpx

        own = self._client is None
        client = self._client or httpx.AsyncClient(timeout=60.0)
        try:
            resp = await client.get(self.settings.kev_url)
            resp.raise_for_status()
            body = resp.json()
            self._save(path, body)
        except Exception:
            log.warning("KEV download failed, using cache if present", exc_info=True)
            cached = self._load_disk(path)
            if cached:
                return cached
            raise
        finally:
            if own:
                await client.aclose()
        cves = {}
        for row in body.get("vulnerabilities") or []:
            cid = str(row.get("cveID") or "").upper()
            if cid:
                cves[cid] = row
        return KevCatalog(fetched_at=time.time(), cves=cves)
