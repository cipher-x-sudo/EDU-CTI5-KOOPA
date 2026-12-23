"""Triage settings: API keys for optional enrichment sources (all degrade gracefully)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class TriageSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_TRIAGE_", env_file=".env", extra="ignore")

    abusech_auth_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("abusech_auth_key", "KOOPA_ABUSECH_AUTH_KEY"),
    )
    virustotal_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("virustotal_api_key", "KOOPA_VIRUSTOTAL_API_KEY"),
    )
    google_safe_browsing_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("google_safe_browsing_key", "KOOPA_GOOGLE_SAFE_BROWSING_KEY"),
    )
    abuseipdb_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("abuseipdb_api_key", "KOOPA_ABUSEIPDB_API_KEY"),
    )
    urlscan_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("urlscan_api_key", "KOOPA_URLSCAN_API_KEY"),
    )
    shodan_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("shodan_api_key", "KOOPA_SHODAN_API_KEY"),
    )
    hibp_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("hibp_api_key", "KOOPA_HIBP_API_KEY"),
    )
    leakix_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("leakix_api_key", "KOOPA_LEAKIX_API_KEY"),
    )
    google_cse_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("google_cse_key", "KOOPA_GOOGLE_CSE_KEY"),
    )
    google_cse_cx: str | None = Field(
        default=None,
        validation_alias=AliasChoices("google_cse_cx", "KOOPA_GOOGLE_CSE_CX"),
    )
    apify_token: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("apify_token", "KOOPA_APIFY_TOKEN"),
    )
    screenshot_url: str = Field(
        default="",
        validation_alias=AliasChoices("screenshot_url", "KOOPA_SCREENSHOT_URL"),
    )
    # Obscura sandbox browser for triage.inspect (CDP endpoint + its bearer token).
    obscura_url: str = Field(
        default="",
        validation_alias=AliasChoices("obscura_url", "KOOPA_OBSCURA_URL"),
    )
    obscura_token: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("obscura_token", "KOOPA_OBSCURA_TOKEN"),
    )
    # Self-hosted IntelOwl: runs a playbook of analyzers on the domain/IP and reports back.
    intelowl_url: str = Field(
        default="",
        validation_alias=AliasChoices("intelowl_url", "KOOPA_INTELOWL_URL"),
    )
    intelowl_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("intelowl_api_key", "KOOPA_INTELOWL_API_KEY"),
    )
    intelowl_playbook: str = Field(
        default="FREE_TO_USE_ANALYZERS",
        validation_alias=AliasChoices("intelowl_playbook", "KOOPA_INTELOWL_PLAYBOOK"),
    )
    intelowl_wait: float = 150.0  # seconds to wait for the job; domain jobs take 60-80 s
    # Self-hosted Cortex (TheHive Project): runs the analyzers its org enabled for the type.
    cortex_url: str = Field(
        default="",
        validation_alias=AliasChoices("cortex_url", "KOOPA_CORTEX_URL"),
    )
    cortex_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("cortex_api_key", "KOOPA_CORTEX_API_KEY"),
    )
    cortex_wait: float = 45.0  # seconds each analyzer job may take (they run in parallel)
    cortex_max_analyzers: int = 15
    http_timeout: float = 15.0
    cache_dir: str = Field(default_factory=lambda: str(Path.home() / ".cache" / "koopa" / "triage"))

    def key(self, name: str) -> str | None:
        val = getattr(self, name, None)
        if val is None:
            return None
        s = val.get_secret_value().strip() if isinstance(val, SecretStr) else str(val).strip()
        return s or None

    def configured(self) -> dict[str, bool]:
        return {
            "abusech": bool(self.key("abusech_auth_key")),
            "virustotal": bool(self.key("virustotal_api_key")),
            "google_safe_browsing": bool(self.key("google_safe_browsing_key")),
            "abuseipdb": bool(self.key("abuseipdb_api_key")),
            "urlscan": bool(self.key("urlscan_api_key")),
            "shodan_internetdb": True,
            "hibp": bool(self.key("hibp_api_key")),
            "leakix": bool(self.key("leakix_api_key")),
            "google_cse": bool(self.key("google_cse_key") and self.google_cse_cx),
            "apify": bool(self.key("apify_token")),
            "screenshot": bool(self.screenshot_url.strip()),
            "sandbox": bool(self.obscura_url.strip() and self.key("obscura_token")),
            "intelowl": bool(self.intelowl_url.strip() and self.key("intelowl_api_key")),
            "cortex": bool(self.cortex_url.strip() and self.key("cortex_api_key")),
        }


@lru_cache
def get_triage_settings() -> TriageSettings:
    return TriageSettings()
