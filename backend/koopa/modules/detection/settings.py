"""Detection module settings.

Defaults come from environment variables (prefix ``KOOPA_DETECTION_``); a collector run's
``config`` dict overrides them key by key (same names, lower case).
"""

from functools import lru_cache
from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict

# Popular platforms whose *domain* must never become a blocking IOC. URLs on them
# (a specific Telegram invite, a hosted phishing page) are still used.
DEFAULT_ALLOWLIST = [
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "microsoft.com",
    "office.com",
    "live.com",
    "outlook.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "amazonaws.com",
    "cloudflare.com",
    "akamaihd.net",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "whatsapp.com",
    "whatsapp.net",
    "wa.me",
    "t.me",
    "telegram.org",
    "telegram.me",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "youtube.com",
    "github.com",
    "githubusercontent.com",
    "bit.ly",
    "tinyurl.com",
]


class DetectionSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="KOOPA_DETECTION_", env_file=".env", extra="ignore"
    )

    # rule generation
    author: str = "KOOPA"
    chunk_size: int = 100  # IOCs per rule
    max_indicators: int = 20_000  # per generate request
    default_formats: list[str] = ["sigma", "yara", "kql", "spl"]
    allowlist_domains: list[str] = list(DEFAULT_ALLOWLIST)
    drop_private_ips: bool = True
    reference_url: str = ""  # e.g. https://koopa.example.com/findings/{finding_id}

    # ATT&CK catalog: a STIX 2.1 bundle (enterprise-attack.json) by path or URL.
    # Empty = the subset bundled with KOOPA.
    attack_bundle: str = ""
    attack_bundle_timeout: float = 30.0
    infer_techniques: bool = True  # map finding categories to techniques

    # detection.auto-rules collector
    auto_min_severity: str = "high"
    auto_formats: list[str] = ["sigma", "yara", "kql", "spl"]
    auto_lookback_hours: float = 24.0
    auto_max_findings: int = 500


@lru_cache
def get_detection_settings() -> DetectionSettings:
    return DetectionSettings()


def effective_config(config: dict[str, Any] | None) -> dict[str, Any]:
    """Module settings overlaid with a run's config (unknown keys are kept as given)."""
    merged = get_detection_settings().model_dump()
    merged.update({k: v for k, v in (config or {}).items() if v is not None})
    return merged
