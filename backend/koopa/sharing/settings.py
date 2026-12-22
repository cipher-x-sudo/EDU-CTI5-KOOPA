"""Per-tenant and global sharing settings."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict

from koopa.core.models.enums import TLP

# Default collection membership for ``koopa-indicators``.
INDICATOR_MIN_SEVERITY = ("high", "critical")
INDICATOR_MIN_CONFIDENCE = 0.7
RESOLVED_STATUSES = ("resolved", "false_positive")

EXPORTABLE_TLP = (TLP.CLEAR, TLP.GREEN, TLP.AMBER, TLP.AMBER_STRICT)


class SharingSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOOPA_SHARING_", env_file=".env", extra="ignore")

    # Default TLP marking stamped on exported objects when a finding has none set.
    default_tlp: str = TLP.AMBER.value
    # MISP push is off by default (export + TAXII only in v1).
    misp_push_enabled: bool = False
    misp_http_timeout: float = 20.0
    # Scheduler re-pushes the daily MISP event this often (same event is updated, not duplicated).
    misp_push_interval_seconds: float = 900.0
    taxii_page_size: int = 100
    # Server-wide MISP (the compose misp-core service); workspaces without their own
    # MISP URL push here. The key is only ever sent to this URL.
    misp_url: str = ""
    misp_api_key: str = ""
    misp_verify_ssl: bool = True


@lru_cache
def get_sharing_settings() -> SharingSettings:
    return SharingSettings()


def tenant_sharing(settings: dict[str, Any] | None) -> dict[str, Any]:
    """Normalise ``Tenant.settings['sharing']`` with defaults."""
    raw = dict((settings or {}).get("sharing") or {})
    tlp = str(raw.get("default_tlp") or get_sharing_settings().default_tlp).lower()
    if tlp not in {t.value for t in EXPORTABLE_TLP}:
        tlp = TLP.AMBER.value
    return {
        "default_tlp": tlp,
        "misp_url": raw.get("misp_url") or get_sharing_settings().misp_url,
        "misp_verify_ssl": bool(raw.get("misp_verify_ssl", get_sharing_settings().misp_verify_ssl)),
        # API key lives encrypted under tenants.settings['sharing_secrets']
        "misp_push_enabled": bool(
            raw.get("misp_push_enabled", get_sharing_settings().misp_push_enabled)
        ),
    }


def finding_tlp(finding_tlp: str | None, tenant_default: str) -> str:
    """Resolve effective TLP: explicit finding value wins; NULL → tenant default."""
    if finding_tlp is None or str(finding_tlp).strip() == "":
        raw = (tenant_default or TLP.AMBER.value).lower()
    else:
        raw = str(finding_tlp).lower()
    try:
        return TLP(raw).value
    except ValueError:
        return TLP.AMBER.value


def is_exportable_tlp(tlp: str) -> bool:
    return tlp.lower() != TLP.RED.value
