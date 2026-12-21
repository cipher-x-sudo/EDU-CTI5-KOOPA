"""Collector readiness: what each collector needs and whether it can run for a tenant."""

from __future__ import annotations

import importlib.util
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from koopa.config import get_settings


@dataclass(frozen=True)
class CollectorNeed:
    """Human-readable requirement for a collector that is not ready."""

    code: str
    message: str


# Collectors that stay disabled until their requirement is met (new + existing tenants).
OPTIONAL_UNTIL_READY: frozenset[str] = frozenset(
    {
        "fraud.telegram",
        "darkweb.telegram",
        "identity.hibp",
        "identity.secret-leaks",
        "identity.stealer-import",
        "fraud.reports-file",
        "darkweb.keyword-feed",
        "darkweb.onion-watch",
        "surface.http-probe",
        "surface.vuln-scan",
        "exposure.social-impersonation",
        "exposure.fake-apps",
        "darkweb.onion-search",
        "exposure.dorks",
        "triage.inspect",
    }
)


def _env(*names: str) -> bool:
    return any(bool(os.environ.get(n, "").strip()) for n in names)


def _truthy_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _tor_enabled(settings: Any) -> bool:
    if getattr(settings, "darkweb_tor_enabled", False):
        return True
    return _truthy_env("KOOPA_DARKWEB_TOR_ENABLED")


def _cfg_path(config: dict[str, Any] | None) -> bool:
    path = (config or {}).get("path")
    return bool(path and str(path).strip())


def _has_authorized_asset(assets: list[dict[str, Any]] | None) -> bool:
    for a in assets or []:
        attrs = a.get("attributes") or {}
        if a.get("type") in ("domain", "ip_range") and attrs.get("scan_authorized"):
            return True
    return False


def collector_need(
    name: str,
    *,
    config: dict[str, Any] | None = None,
    assets: list[dict[str, Any]] | None = None,
) -> CollectorNeed | None:
    """Return a need if the collector cannot run usefully; else ``None``."""
    cfg = config or {}
    settings = get_settings()

    if name == "fraud.telegram" or name == "darkweb.telegram":
        if _env("KOOPA_TELEGRAM_API_ID") and _env("KOOPA_TELEGRAM_API_HASH"):
            if name == "darkweb.telegram" and not (cfg.get("chats") or cfg.get("path")):
                return CollectorNeed("telegram_chats", "needs config.chats or config.path")
            return None
        return CollectorNeed(
            "telegram",
            "needs KOOPA_TELEGRAM_API_ID / KOOPA_TELEGRAM_API_HASH",
        )
    if name == "identity.hibp":
        return CollectorNeed("hibp", "HIBP integration is not configured")
    if name == "identity.secret-leaks":
        if _env("KOOPA_GITHUB_TOKEN"):
            return None
        return CollectorNeed("github", "needs KOOPA_GITHUB_TOKEN")
    if name == "identity.stealer-import":
        if _cfg_path(cfg):
            return None
        return CollectorNeed("stealer_path", "needs config.path (stealer log file/zip)")
    if name == "fraud.reports-file":
        if _cfg_path(cfg):
            return None
        return CollectorNeed("reports_path", "needs config.path (complaint file)")
    if name == "darkweb.keyword-feed":
        if _cfg_path(cfg):
            return None
        return CollectorNeed("keyword_path", "needs config.path (keyword JSON feed)")
    if name == "darkweb.onion-watch":
        if _tor_enabled(settings):
            return None
        return CollectorNeed("tor", "Tor disabled (KOOPA_DARKWEB_TOR_ENABLED)")
    if name == "darkweb.onion-search":
        if not _tor_enabled(settings):
            return CollectorNeed("tor", "Tor disabled (KOOPA_DARKWEB_TOR_ENABLED)")
        if cfg.get("runner") != "onionsearch":
            return None  # built-in multi-engine search needs only Tor
        from koopa.modules.darkweb.settings import get_darkweb_settings

        binary = str(cfg.get("onionsearch_path") or get_darkweb_settings().onionsearch_path)
        if shutil.which(binary) or Path(binary).is_file():
            return None
        return CollectorNeed(
            "onionsearch",
            "needs onionsearch CLI (pip install onionsearch) or config.onionsearch_path",
        )
    if name in ("surface.http-probe", "surface.vuln-scan"):
        if _has_authorized_asset(assets):
            return None
        return CollectorNeed("surface_auth", "needs an authorised domain")
    if name == "exposure.social-impersonation":
        from koopa.modules.exposure.settings import get_exposure_settings

        binary = str(cfg.get("maigret_path") or get_exposure_settings().maigret_path)
        if shutil.which(binary) or Path(binary).is_file():
            return None
        return CollectorNeed(
            "maigret", "needs maigret CLI (pip install maigret) or config.maigret_path"
        )
    if name == "exposure.fake-apps":
        if importlib.util.find_spec("google_play_scraper") is None:
            return CollectorNeed(
                "google_play_scraper", "needs google-play-scraper (exposure extra)"
            )
        return None
    if name == "exposure.dorks":
        if (_env("KOOPA_GOOGLE_CSE_KEY") and _env("KOOPA_GOOGLE_CSE_CX")) or _env(
            "KOOPA_APIFY_TOKEN"
        ):
            return None
        return CollectorNeed(
            "search_api",
            "needs KOOPA_GOOGLE_CSE_KEY + KOOPA_GOOGLE_CSE_CX or KOOPA_APIFY_TOKEN",
        )
    if name == "triage.inspect":
        if _env("KOOPA_OBSCURA_URL") and _env("KOOPA_OBSCURA_TOKEN"):
            return None
        return CollectorNeed("obscura", "needs KOOPA_OBSCURA_URL + KOOPA_OBSCURA_TOKEN")
    return None


def default_enabled_for_new(
    name: str,
    *,
    config: dict[str, Any] | None = None,
    assets: list[dict[str, Any]] | None = None,
) -> bool:
    if name not in OPTIONAL_UNTIL_READY:
        return True
    return collector_need(name, config=config, assets=assets) is None


def should_auto_enable(
    name: str,
    *,
    config: dict[str, Any] | None = None,
    assets: list[dict[str, Any]] | None = None,
) -> bool:
    """True when a previously disabled optional collector becomes ready."""
    if name not in OPTIONAL_UNTIL_READY:
        return False
    return collector_need(name, config=config, assets=assets) is None
