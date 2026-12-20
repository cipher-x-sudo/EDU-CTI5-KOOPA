"""AI Analyst settings (env prefix ``KOOPA_ANALYST_``; API key ``KOOPA_ANTHROPIC_API_KEY``)."""

from functools import lru_cache
from typing import Literal

from pydantic import AliasChoices, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class AnalystSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_ANALYST_", env_file=".env", extra="ignore")

    # --- LLM provider ------------------------------------------------------------------
    # "anthropic" uses the Claude Messages API when a key is configured; "litellm" routes to
    # any LiteLLM-supported model (e.g. "openai/gpt-4o-mini", "gemini/gemini-2.5-flash",
    # "ollama/llama3.1" with litellm_base_url); "none" disables every LLM feature
    # (extraction, STIX export and the deterministic briefing still work).
    provider: Literal["anthropic", "litellm", "openai", "none"] = "anthropic"
    anthropic_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "anthropic_api_key", "KOOPA_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY"
        ),
    )
    anthropic_base_url: str | None = None  # e.g. a gateway; None = the SDK default
    litellm_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "litellm_api_key", "KOOPA_ANALYST_LITELLM_API_KEY", "KOOPA_LITELLM_API_KEY"
        ),
    )
    litellm_base_url: str | None = None  # e.g. http://ollama:11434 for local models
    openai_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("openai_api_key", "KOOPA_OPENAI_API_KEY", "OPENAI_API_KEY"),
    )
    openai_base_url: str = Field(
        default="https://api.openai.com/v1",
        validation_alias=AliasChoices("openai_base_url", "KOOPA_OPENAI_BASE_URL"),
    )
    model: str = "claude-opus-5-5"
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    # server-side refusal fallback ("default" lets the API choose; "" disables it)
    fallbacks: str = "default"
    max_tokens: int = Field(default=16_000, ge=256, le=64_000)  # per model response
    timeout: float = Field(default=120.0, gt=0)  # seconds per request
    max_retries: int = Field(default=2, ge=0, le=10)

    # --- Ask (agentic tool loop) ---------------------------------------------------------
    max_tool_iterations: int = Field(default=8, ge=1, le=30)
    max_total_tokens: int = Field(default=250_000, ge=1_000)  # input + output, whole loop
    tool_result_max_chars: int = Field(default=20_000, ge=1_000)
    question_max_chars: int = Field(default=4_000, ge=100)

    # --- Reports -------------------------------------------------------------------------
    report_max_chars: int = Field(default=200_000, ge=1_000)
    max_submit_iocs: int = Field(default=200, ge=1, le=2_000)
    allowlist_domains: list[str] = []  # added to the built-in allowlist
    use_default_allowlist: bool = True
    include_private_ips: bool = False

    # --- Optional URL fetching for reports (off by default) ------------------------------
    fetch_enabled: bool = False
    fetch_timeout: float = 15.0
    fetch_max_bytes: int = 5_000_000
    fetch_allow_private: bool = False  # SSRF guard: refuse non-public addresses

    def api_key(self) -> str | None:
        if self.anthropic_api_key is None:
            return None
        key = self.anthropic_api_key.get_secret_value().strip()
        return key or None

    def litellm_key(self) -> str | None:
        if self.litellm_api_key is None:
            return None
        key = self.litellm_api_key.get_secret_value().strip()
        return key or None

    def openai_key(self) -> str | None:
        if self.openai_api_key is None:
            return None
        key = self.openai_api_key.get_secret_value().strip()
        return key or None

    @property
    def llm_enabled(self) -> bool:
        if self.provider == "none":
            return False
        if self.provider == "litellm":
            return bool(
                self.litellm_key() or self.litellm_base_url or self.model.startswith("ollama/")
            )
        if self.provider == "openai":
            return self.openai_key() is not None
        return self.api_key() is not None


@lru_cache
def get_analyst_settings() -> AnalystSettings:
    return AnalystSettings()
