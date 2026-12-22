"""Dark Web module settings (``KOOPA_DARKWEB_`` + Tor / Telegram env)."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict


class DarkwebSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_DARKWEB_", env_file=".env", extra="ignore")

    ransomware_base: str = "https://api.ransomware.live/v2"
    ransomlook_base: str = "https://www.ransomlook.io/api"
    ransomlook_enabled: bool = True
    ransomwatch_posts_url: str = (
        "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json"
    )
    ransomwatch_enabled: bool = False  # archived / legacy; off unless explicitly enabled
    dls_monitor_posts_url: str = (
        "https://raw.githubusercontent.com/cyberiskvision/dls-monitor/main/posts.json"
    )
    dls_monitor_enabled: bool = True
    dls_monitor_max_bytes: int = 20_000_000
    user_agent: str = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"
    http_timeout: float = 30.0
    rate_limit: int = 30
    rate_window_sec: float = 60.0
    snippet_max_chars: int = 500
    min_confidence: float = 0.6  # drop matches below this
    recent_days: int = 30
    # Tor onion crawler — OFF by default
    tor_enabled: bool = False
    tor_socks: str = "socks5h://127.0.0.1:9050"
    # Lacus capture service (darkweb.capture); empty = off. Compose: http://lacus:7100
    lacus_url: str = ""
    lacus_wait: float = 240.0  # onion pages over Tor are slow
    tor_max_bytes: int = 512_000
    tor_timeout: float = 45.0
    # onion-watch: leak sites from ransomware.live's group list (live onion DLS only).
    # Each run checks a random batch so a run fits the scheduler timeout; every 4h covers all daily.
    onion_max_sites: int = 24
    onion_concurrency: int = 6
    onion_deadline: float = 220.0
    # OnionSearch CLI (GPL-3.0, external process; needs Tor)
    onionsearch_path: str = "onionsearch"
    onionsearch_limit: int = 1
    onionsearch_timeout: float = 120.0
    onionsearch_max_queries: int = 2


@lru_cache
def get_darkweb_settings() -> DarkwebSettings:
    base = DarkwebSettings()
    # Allow KOOPA_DARKWEB_TOR_ENABLED as documented name (pydantic maps tor_enabled).
    raw = os.environ.get("KOOPA_DARKWEB_TOR_ENABLED")
    if raw is not None:
        base = base.model_copy(update={"tor_enabled": raw.strip().lower() in ("1", "true", "yes")})
    return base


def effective_config(config: dict[str, Any] | None) -> DarkwebSettings:
    allowed = set(DarkwebSettings.model_fields)
    base = get_darkweb_settings().model_dump()
    base.update({k: v for k, v in (config or {}).items() if v is not None and k in allowed})
    return DarkwebSettings.model_validate(base)


def telegram_creds(config: dict[str, Any] | None = None) -> tuple[str | None, str | None]:
    cfg = config or {}
    api_id = str(cfg.get("api_id") or os.environ.get("KOOPA_TELEGRAM_API_ID") or "") or None
    api_hash = str(cfg.get("api_hash") or os.environ.get("KOOPA_TELEGRAM_API_HASH") or "") or None
    return api_id, api_hash
