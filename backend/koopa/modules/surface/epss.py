"""FIRST EPSS scores (batch lookup, file cache)."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from koopa.modules.surface.settings import SurfaceSettings, get_surface_settings

log = logging.getLogger("koopa.surface.epss")


@dataclass
class EpssScores:
    fetched_at: float
    scores: dict[str, float] = field(default_factory=dict)

    def get(self, cve_id: str) -> float | None:
        return self.scores.get(cve_id.upper())


def _cache_path(settings: SurfaceSettings, digest: str) -> Path:
    return Path(settings.cache_dir) / f"epss_{digest}.json"


class FakeEpssClient:
    def __init__(self, scores: dict[str, float] | None = None):
        self.scores = {k.upper(): float(v) for k, v in (scores or {}).items()}

    async def lookup(self, cve_ids: list[str]) -> EpssScores:
        out = {c.upper(): self.scores.get(c.upper(), 0.0) for c in cve_ids}
        return EpssScores(fetched_at=time.time(), scores=out)


class EpssClient:
    def __init__(self, settings: SurfaceSettings | None = None, client: Any | None = None):
        self.settings = settings or get_surface_settings()
        self._client = client

    async def lookup(self, cve_ids: list[str]) -> EpssScores:
        ids = sorted({c.upper() for c in cve_ids if c})
        if not ids:
            return EpssScores(fetched_at=time.time())
        digest = str(hash(tuple(ids)))[-12:]
        path = _cache_path(self.settings, digest)
        if path.is_file():
            age_h = (time.time() - path.stat().st_mtime) / 3600
            if age_h <= self.settings.epss_cache_hours:
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    scores = {
                        str(r.get("cve")).upper(): float(r.get("epss") or 0)
                        for r in raw.get("data") or []
                        if r.get("cve")
                    }
                    return EpssScores(fetched_at=path.stat().st_mtime, scores=scores)
                except (json.JSONDecodeError, TypeError, ValueError):
                    pass
        import httpx

        params = urlencode([("cve", c) for c in ids])
        url = f"{self.settings.epss_url}?{params}"
        own = self._client is None
        client = self._client or httpx.AsyncClient(timeout=60.0)
        try:
            resp = await client.get(url)
            resp.raise_for_status()
            body = resp.json()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(body), encoding="utf-8")
        except Exception:
            log.warning("EPSS lookup failed", exc_info=True)
            if path.is_file():
                raw = json.loads(path.read_text(encoding="utf-8"))
                scores = {
                    str(r.get("cve")).upper(): float(r.get("epss") or 0)
                    for r in raw.get("data") or []
                    if r.get("cve")
                }
                return EpssScores(fetched_at=path.stat().st_mtime, scores=scores)
            raise
        finally:
            if own:
                await client.aclose()
        scores = {
            str(r.get("cve")).upper(): float(r.get("epss") or 0)
            for r in body.get("data") or []
            if r.get("cve")
        }
        return EpssScores(fetched_at=time.time(), scores=scores)
