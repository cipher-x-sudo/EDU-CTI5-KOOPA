"""Attack Surface module settings (``KOOPA_SURFACE_`` env prefix)."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class SurfaceSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_SURFACE_", env_file=".env", extra="ignore")

    user_agent: str = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"
    http_timeout: float = 15.0
    crtsh_base: str = "https://crt.sh/"
    crtsh_limit: int = 100
    crtsh_timeout: float = 25.0
    subfinder_path: str = "subfinder"
    httpx_path: str = "httpx"
    nuclei_path: str = "nuclei"
    max_hosts_per_run: int = 200
    stale_after_days: int = 30
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    epss_url: str = "https://api.first.org/data/v1/epss"
    # Absolute user cache dir: a relative path breaks when the CWD is not writable (e.g. /app).
    cache_dir: str = Field(default_factory=lambda: _default_cache_dir())
    kev_cache_hours: int = 24
    epss_cache_hours: int = 12
    nuclei_allowlist_path: str = ""
    nuclei_excluded_tags: str = "intrusive,dos,fuzzing,brute"
    nuclei_exclude_severity: str = "unknown"
    nuclei_rate_limit: int = 10
    nuclei_concurrency: int = 5
    nuclei_bulk_size: int = 25
    httpx_rate_limit: int = 10
    cert_warn_days: tuple[int, ...] = (30, 14, 7)
    spf_max_lookups: int = 10
    subfinder_passive: bool = True
    # Lab / docker-compose only — never enable against untrusted networks.
    allow_private_targets: bool = False


def _default_cache_dir() -> str:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return str(Path(base) / "koopa" / "surface")


@lru_cache
def get_surface_settings() -> SurfaceSettings:
    return SurfaceSettings()


def effective_config(config: dict[str, Any] | None) -> SurfaceSettings:
    allowed = set(SurfaceSettings.model_fields)
    base = get_surface_settings().model_dump()
    base.update({k: v for k, v in (config or {}).items() if v is not None and k in allowed})
    return SurfaceSettings.model_validate(base)


def default_nuclei_allowlist() -> Path:
    from importlib import resources

    return Path(str(resources.files("koopa.modules.surface.data") / "nuclei_allowlist.txt"))


def default_takeover_fingerprints() -> Path:
    from importlib import resources

    return Path(str(resources.files("koopa.modules.surface.data") / "takeover_fingerprints.json"))
