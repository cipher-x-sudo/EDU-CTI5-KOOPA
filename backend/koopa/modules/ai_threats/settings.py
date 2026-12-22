"""AI Threats module settings (environment prefix ``KOOPA_AI_``).

A collector run's ``config`` dict overrides these key by key (same names, lower case).
"""

from functools import lru_cache
from typing import Any

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class AIThreatSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_AI_", env_file=".env", extra="ignore")

    # Hugging Face Hub
    hf_endpoint: str = "https://huggingface.co"
    hf_token: SecretStr | None = None  # read-only token for gated repos (optional)
    max_files_per_repo: int = 40
    max_fetch_mb: int = 64  # bytes downloaded per file (range reads keep this small)
    scan_custom_code: bool = True  # trust_remote_code repos: scan their .py files
    scan_model_card: bool = True  # README.md prompt-injection check

    # package registries
    pypi_endpoint: str = "https://pypi.org"
    npm_endpoint: str = "https://registry.npmjs.org"
    max_archive_mb: int = 25  # sdist/wheel/tarball size for deep scans
    new_package_days: int = 30

    # API uploads
    max_upload_mb: int = 512

    # collectors
    http_timeout: float = 30.0
    concurrency: int = 8
    typosquat_candidates: int = 150  # generated names checked per watched package
    include_popular: bool = False  # also watch the built-in popular AI package list
    brand_search: bool = True  # search hubs/registries for the tenant's brand names
    brand_search_limit: int = 20
    run_budget_sec: float = 240.0  # stop starting scans after this (scheduler timeout 300 s)


@lru_cache
def get_ai_settings() -> AIThreatSettings:
    return AIThreatSettings()


def effective_config(config: dict[str, Any] | None) -> AIThreatSettings:
    base = get_ai_settings().model_dump()
    base.update({k: v for k, v in (config or {}).items() if v is not None and k in base})
    return AIThreatSettings.model_validate(base)
