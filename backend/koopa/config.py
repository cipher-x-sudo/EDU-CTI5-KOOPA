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

    # Certificate Transparency (shared; exposure collectors read this)
    # Override the public certstream feed with a self-hosted server when needed.
    ct_certstream_url: str = "wss://certstream.calidog.io/"

    # Collector scheduler (separate process: ``koopa scheduler``)
    scheduler_enabled: bool = True
    scheduler_interval_seconds: float = 5.0
    scheduler_run_timeout: float = 300.0
    scheduler_concurrency: int = 8

    # AI calls running at once across all KOOPA processes (KOOPA_AI_MAX_PARALLEL); the rest
    # wait their turn. ai_slot_ttl frees a slot if a process dies mid-call.
    ai_max_parallel: int = 7
    ai_slot_ttl: float = 300.0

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
    # Require consecutive downs to span at least this long before taken_down.
    takedown_down_span_hours: float = 2.0
    takedown_liveness_timeout: float = 8.0
    takedown_liveness_minutes: float = 60.0
    takedown_liveness_concurrency: int = 4
    # Separate scheduler loop interval for takedown jobs (seconds).
    takedown_jobs_interval_seconds: float = 60.0
    takedown_max_redirects: int = 5
    # After taken_down: recheck at this interval for N days, then stop.
    takedown_recheck_hours: float = 24.0
    takedown_recheck_days: float = 7.0
    # Platform sender fallback when tenant has no contact_email in settings.
    takedown_sender_name: str = "KOOPA Takedown Desk"
    takedown_sender_email: str = "takedowns@localhost"
    takedown_smtp_host: str = ""
    takedown_smtp_port: int = 587
    takedown_smtp_user: str = ""
    takedown_smtp_password: str = ""
    takedown_rdap_timeout: float = 8.0
    takedown_user_agent: str = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"


@lru_cache
def get_settings() -> Settings:
    return Settings()
