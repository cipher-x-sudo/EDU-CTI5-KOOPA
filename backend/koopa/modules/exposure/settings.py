"""Exposure module settings.

Defaults come from environment variables (prefix ``KOOPA_EXPOSURE_``); a collector run's
``config`` dict overrides them key by key (same names, lower case).
"""

from functools import lru_cache
from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict

from koopa.modules.exposure.permutations import DEFAULT_DICTIONARY, DEFAULT_TLDS


class ExposureSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_EXPOSURE_", env_file=".env", extra="ignore")

    # permutation engine
    max_candidates: int = 2000
    tlds: list[str] = list(DEFAULT_TLDS)
    dictionary: list[str] = list(DEFAULT_DICTIONARY)
    fuzzers: list[str] | None = None  # None = all permutation types

    # DNS
    dns_nameservers: list[str] = []
    dns_timeout: float = 3.0
    dns_concurrency: int = 50

    # Certificate Transparency
    certstream_url: str = "wss://certstream.calidog.io/"
    ct_min_score: float = 0.80
    ct_dedupe_size: int = 100_000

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
    fetch_official: bool = True


@lru_cache
def get_exposure_settings() -> ExposureSettings:
    return ExposureSettings()


def effective_config(config: dict[str, Any] | None) -> dict[str, Any]:
    """Module settings overlaid with a run's config (unknown keys are kept as given)."""
    merged = get_exposure_settings().model_dump()
    merged.update({k: v for k, v in (config or {}).items() if v is not None})
    return merged
