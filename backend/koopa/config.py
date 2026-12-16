"""Runtime configuration, loaded from environment variables (prefix ``KOOPA_``)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_", env_file=".env", extra="ignore")

    env: str = "dev"

    # Runtime connection: a non-owner role, so PostgreSQL row-level security applies.
    database_url: str = "postgresql+asyncpg://koopa_app:koopa_app@localhost:5432/koopa"
    # Owner connection: used only for migrations and admin CLI commands.
    database_admin_url: str = "postgresql+asyncpg://koopa:koopa@localhost:5432/koopa"

    redis_url: str = "redis://localhost:6379/0"
    raw_stream: str = "koopa.raw"
    findings_stream: str = "koopa.findings"
    worker_group: str = "koopa-pipeline"

    # Pipeline tuning
    domain_similarity_threshold: float = 0.80
    finding_min_risk: int = 20

    # Collector scheduler (separate process: ``koopa scheduler``)
    scheduler_enabled: bool = True
    scheduler_interval_seconds: float = 30.0
    scheduler_run_timeout: float = 300.0
    scheduler_concurrency: int = 4

    # Alerts / response
    secret_key: str = "dev-only-change-me-koopa-secret-key"
    public_url: str = "http://localhost:8000"
    alerts_group: str = "koopa-alerts"
    alerts_http_timeout: float = 10.0
    alerts_allow_http: bool = False
    alerts_max_attempts: int = 5
    alerts_rate_limit_per_minute: int = 20
    alerts_backoff_base_seconds: float = 30.0
    alerts_backoff_cap_seconds: float = 900.0  # 15 min
    alerts_retry_interval_seconds: float = 30.0
    # Notifier: retries when a finding-change arrives before the row is visible.
    alerts_finding_ready_attempts: int = 5
    alerts_finding_ready_delay_seconds: float = 0.05
    # Comma-separated hostnames allowed despite private DNS (dev docker e2e only).
    alerts_dev_allow_hosts: str = ""

    def alert_dev_allow_host_set(self) -> set[str]:
        return {h.strip().lower() for h in self.alerts_dev_allow_hosts.split(",") if h.strip()}

    # Takedowns (Response layer)
    takedown_dry_run: bool = True
    takedown_sla_hours: float = 168.0  # 7 days
    takedown_follow_up_hours: float = 48.0
    takedown_max_follow_ups: int = 2
    takedown_rate_limit_per_hour: int = 10
    takedown_down_streak: int = 3
    takedown_liveness_timeout: float = 8.0
    # Platform sender fallback when tenant has no contact_email in settings.
    takedown_sender_name: str = "KOOPA Takedown Desk"
    takedown_sender_email: str = "takedowns@localhost"
    takedown_smtp_host: str = ""
    takedown_smtp_port: int = 587
    takedown_smtp_user: str = ""
    takedown_smtp_password: str = ""
    takedown_rdap_timeout: float = 8.0


@lru_cache
def get_settings() -> Settings:
    return Settings()
