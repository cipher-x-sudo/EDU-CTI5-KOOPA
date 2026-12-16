"""Identity Exposure module settings (environment prefix ``KOOPA_IDENTITY_``).

Reuses ``KOOPA_GITHUB_TOKEN`` for secret-leak collection and ``KOOPA_SECRET_KEY`` for
field encryption (via :mod:`koopa.alerts.crypto`).
"""

import os
from functools import lru_cache
from typing import Any

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class IdentitySettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_IDENTITY_", env_file=".env", extra="ignore")

    hudsonrock_base: str = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
    user_agent: str = "KOOPA/0.1"
    http_timeout: float = 30.0
    rate_limit: int = 50  # max requests per window
    rate_window_sec: float = 10.0
    stealer_max_uncompressed_mb: int = 50
    stealer_max_files: int = 500
    github_token: SecretStr | None = None
    recent_infection_days: int = 30


@lru_cache
def get_identity_settings() -> IdentitySettings:
    base = IdentitySettings()
    raw = os.environ.get("KOOPA_GITHUB_TOKEN")
    if raw:
        return base.model_copy(update={"github_token": SecretStr(raw)})
    return base


def effective_config(config: dict[str, Any] | None) -> IdentitySettings:
    allowed = set(IdentitySettings.model_fields)
    base = get_identity_settings().model_dump()
    base.update({k: v for k, v in (config or {}).items() if v is not None and k in allowed})
    return IdentitySettings.model_validate(base)
