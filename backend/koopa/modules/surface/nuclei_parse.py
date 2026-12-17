"""Parse nuclei JSONL output and apply safe tag filtering."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Nuclei severity "info" stays inventory metadata unless the template ID matches
# one of these actionable entries (exact basename or substring of template-id).
ACTIONABLE_NUCLEI_INFO_TEMPLATES: frozenset[str] = frozenset(
    {
        "ssl-expired",
        "expired-ssl-certificate",
        "detect-expired-ssl",
        "ssl-issuer-expired",
        "weak-cipher-suites",
        "ssl-weak-cipher-suites",
        "deprecated-tls",
        "deprecated-tls-version",
        "tls-1.0-enabled",
        "tls-1.1-enabled",
        "tls10-detect",
        "tls11-detect",
        "sslv2-detect",
        "sslv3-detect",
        "spf-missing",
        "missing-spf",
        "missing-spf-record",
        "dns-missing-spf",
        "dmarc-missing",
        "missing-dmarc",
        "missing-dmarc-record",
        "dns-missing-dmarc",
    }
)


@dataclass
class NucleiFinding:
    template_id: str
    name: str
    severity: str
    host: str
    matched_at: str
    tags: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


def excluded_tags(settings_csv: str) -> set[str]:
    return {t.strip().lower() for t in settings_csv.split(",") if t.strip()}


def is_safe_template(tags: list[str], banned: set[str]) -> bool:
    low = {t.lower() for t in tags}
    return not (low & banned)


def nuclei_template_basename(template_id: str) -> str:
    tid = (template_id or "").lower().replace("\\", "/").strip()
    base = tid.rsplit("/", 1)[-1]
    for suffix in (".yaml", ".yml"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base


def is_actionable_nuclei_info(finding: NucleiFinding) -> bool:
    """True when an info-severity template is explicitly actionable."""
    tid = (finding.template_id or "").lower().replace("\\", "/")
    base = nuclei_template_basename(finding.template_id)
    for entry in ACTIONABLE_NUCLEI_INFO_TEMPLATES:
        e = entry.lower().replace("\\", "/")
        ebase = nuclei_template_basename(entry)
        if e == tid or ebase == base or e in tid or ebase in tid:
            return True
    return False


def nuclei_info_is_inventory_metadata(finding: NucleiFinding) -> bool:
    """Info detections (issuer/WAF/tech/TLS listing) go to host/service attributes."""
    if (finding.severity or "").strip().lower() != "info":
        return False
    if finding.cve_ids:
        return False
    return not is_actionable_nuclei_info(finding)


def load_nuclei_templates(path: str | Path, banned: set[str]) -> list[str]:
    """Load allowlist entries; drop lines that embed a banned tag token."""
    text = Path(path).read_text(encoding="utf-8")
    templates: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        low = line.lower().replace("\\", "/")
        parts = {p for p in low.replace("-", "/").split("/") if p}
        if parts & banned or any(b in low for b in banned):
            continue
        templates.append(line)
    return templates


def parse_nuclei_line(
    line: str | bytes, *, banned_tags: set[str] | None = None
) -> NucleiFinding | None:
    if isinstance(line, bytes):
        line = line.decode("utf-8", errors="replace")
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    info = data.get("info") or {}
    tags = info.get("tags") or data.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]
    tags = [str(t) for t in tags]
    if banned_tags and not is_safe_template(tags, banned_tags):
        return None
    classification = info.get("classification") or {}
    cve = classification.get("cve-id") or classification.get("cve_id") or []
    if isinstance(cve, str):
        cve = [cve]
    host = str(data.get("host") or data.get("matched-at") or data.get("ip") or "")
    return NucleiFinding(
        template_id=str(data.get("template-id") or data.get("templateID") or ""),
        name=str(info.get("name") or data.get("template-id") or "nuclei"),
        severity=str(info.get("severity") or "unknown"),
        host=host,
        matched_at=str(data.get("matched-at") or host),
        tags=tags,
        cve_ids=[str(c).upper() for c in cve if c],
        raw=data,
    )
