"""Exposure module settings.

Defaults come from environment variables (prefix ``KOOPA_EXPOSURE_``); a collector run's
``config`` dict overrides them key by key (same names, lower case).
``KOOPA_CT_CERTSTREAM_URL`` (global) overrides the default certstream websocket URL.
"""

from functools import lru_cache
from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict

from koopa.modules.exposure.permutations import DEFAULT_DICTIONARY, DEFAULT_TLDS

# Used when system / configured resolvers time out (tenant can disable via config).
DEFAULT_DNS_FALLBACK_NAMESERVERS = ["8.8.8.8", "1.1.1.1"]


class ExposureSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_EXPOSURE_", env_file=".env", extra="ignore")

    # permutation engine
    max_candidates: int = 2000
    tlds: list[str] = list(DEFAULT_TLDS)
    dictionary: list[str] = list(DEFAULT_DICTIONARY)
    fuzzers: list[str] | None = None  # None = all permutation types

    # DNS — primary defaults to public resolvers; on timeout fallback uses system DNS
    dns_nameservers: list[str] = ["1.1.1.1", "8.8.8.8"]
    dns_timeout: float = 3.0
    dns_concurrency: int = 30
    dns_fallback_on_timeout: bool = True
    dns_fallback_nameservers: list[str] = list(DEFAULT_DNS_FALLBACK_NAMESERVERS)

    # Certificate Transparency
    # ct_backend: auto (try certstream, else crt.sh) | certstream | crtsh
    ct_backend: str = "auto"
    certstream_url: str = "wss://certstream.calidog.io/"
    certstream_open_timeout: float = 8.0
    certstream_listen_seconds: float = 90.0
    certstream_max_reconnects: int | None = 0  # scheduled runs: one connect attempt
    ct_min_score: float = 0.80
    ct_dedupe_size: int = 100_000
    crtsh_limit: int = 50
    crtsh_timeout: float = 20.0
    # Wall-clock cap for one ct-stream run (probe + crt.sh / certstream consume).
    ct_max_run_seconds: float = 60.0

    # phishing feeds: openphish | destroylist | phishing-database (+ urlhaus with Auth-Key)
    phish_feeds: list[str] = ["openphish", "destroylist", "phishing-database"]

    # social impersonation (maigret CLI)
    maigret_path: str = "maigret"
    maigret_top_sites: int = 100
    maigret_timeout: float = 8.0
    maigret_run_timeout: float = 180.0
    social_min_username_length: int = 4  # short handles (e.g. "hbl") hit unrelated people

    # fake apps (Google Play search)
    app_store_lang: str = "en"
    app_store_country: str = "pk"
    app_search_limit: int = 20

    # page analysis
    http_timeout: float = 10.0
    http_max_bytes: int = 2_000_000
    http_user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
    )
    http_allow_private: bool = False  # SSRF guard: refuse non-public addresses
    page_concurrency: int = 10
    page_max_findings: int = 200
    official_favicon_hashes: list[int] = []
    favicon_max_distance: int = 8  # dHash hamming distance for "similar-favicon"
    fetch_official: bool = True


@lru_cache
def get_exposure_settings() -> ExposureSettings:
    return ExposureSettings()


def effective_config(config: dict[str, Any] | None) -> dict[str, Any]:
    """Module settings overlaid with a run's config (unknown keys are kept as given)."""
    from koopa.config import get_settings

    merged = get_exposure_settings().model_dump()
    # Global KOOPA_CT_CERTSTREAM_URL wins over the exposure default when set.
    global_url = (get_settings().ct_certstream_url or "").strip()
    if global_url:
        merged["certstream_url"] = global_url
    merged.update({k: v for k, v in (config or {}).items() if v is not None})
    return merged
