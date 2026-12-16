"""English abuse-report templates by reason (string.Template, no heavy deps)."""

from __future__ import annotations

from string import Template
from typing import Any

_COMMON_FOOTER = """
---
Reference: $reference
Sender: $sender_name <$sender_email>
Organisation: $tenant_name
This notice is sent on behalf of the brand owner listed above. Please confirm
receipt and advise when the reported content has been removed.
""".strip()

TEMPLATES: dict[str, Template] = {
    "phishing": Template(
        """
Subject: Abuse report — phishing / brand impersonation ($target)

Dear Abuse Team,

We are reporting a phishing / brand-impersonation resource that imitates our
organisation and is likely used to harvest credentials or personal data.

Reported target: $target
Finding: $finding_title
First seen: $first_seen
Last seen: $last_seen
Matched official asset: $asset_value
Risk factors: $risk_factors

Evidence summary:
$evidence_summary

Please investigate and remove or suspend the resource, and block related
infrastructure where appropriate under your AUP / Acceptable Use Policy.

$_footer
""".strip()
    ),
    "trademark": Template(
        """
Subject: Trademark / brand abuse notice ($target)

Dear Abuse Team,

We are reporting unauthorised use of our brand / trademark.

Reported target: $target
Finding: $finding_title
First seen: $first_seen
Last seen: $last_seen
Matched official asset: $asset_value

Evidence summary:
$evidence_summary

Please remove or disable the infringing content and confirm when complete.

$_footer
""".strip()
    ),
    "impersonation": Template(
        """
Subject: Impersonation report ($target)

Dear Abuse Team,

We are reporting an account or page that impersonates our organisation or staff.

Reported target: $target
Finding: $finding_title
First seen: $first_seen
Last seen: $last_seen
Matched official asset: $asset_value

Evidence summary:
$evidence_summary

Please disable the impersonating account/page and confirm when complete.

$_footer
""".strip()
    ),
    "malware": Template(
        """
Subject: Malware / malicious content report ($target)

Dear Abuse Team,

We are reporting a resource distributing or hosting malware related to our brand.

Reported target: $target
Finding: $finding_title
First seen: $first_seen
Last seen: $last_seen
Matched official asset: $asset_value
Risk factors: $risk_factors

Evidence summary:
$evidence_summary

Please remove the malware and quarantine related hosts under your AUP.

$_footer
""".strip()
    ),
    "fraud": Template(
        """
Subject: Fraud / scam content report ($target)

Dear Abuse Team,

We are reporting fraudulent content that abuses our brand to deceive customers.

Reported target: $target
Finding: $finding_title
First seen: $first_seen
Last seen: $last_seen
Matched official asset: $asset_value

Evidence summary:
$evidence_summary

Please remove the fraudulent content and confirm when complete.

$_footer
""".strip()
    ),
}


def render_report(
    reason: str,
    *,
    reference: str,
    target: str,
    finding_title: str,
    first_seen: str,
    last_seen: str,
    asset_value: str,
    risk_factors: str,
    evidence_summary: str,
    sender_name: str,
    sender_email: str,
    tenant_name: str,
) -> tuple[str, str]:
    """Return (subject, body) for the given reason."""
    tmpl = TEMPLATES.get(reason) or TEMPLATES["phishing"]
    footer = Template(_COMMON_FOOTER).safe_substitute(
        reference=reference,
        sender_name=sender_name,
        sender_email=sender_email,
        tenant_name=tenant_name,
    )
    full = tmpl.safe_substitute(
        reference=reference,
        target=target,
        finding_title=finding_title,
        first_seen=first_seen or "—",
        last_seen=last_seen or "—",
        asset_value=asset_value or "—",
        risk_factors=risk_factors or "—",
        evidence_summary=evidence_summary or "(none)",
        sender_name=sender_name,
        sender_email=sender_email,
        tenant_name=tenant_name,
        _footer=footer,
    )
    lines = full.splitlines()
    subject = "Abuse report"
    body_start = 0
    if lines and lines[0].lower().startswith("subject:"):
        subject = lines[0].split(":", 1)[1].strip()
        body_start = 1
        while body_start < len(lines) and not lines[body_start].strip():
            body_start += 1
    return subject, "\n".join(lines[body_start:]).strip() + "\n"


def evidence_summary_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in ("urls", "domains", "ips", "handles", "notes"):
        val = evidence.get(key)
        if not val:
            continue
        if isinstance(val, list):
            parts.append(f"- {key}: {', '.join(str(x) for x in val)}")
        else:
            parts.append(f"- {key}: {val}")
    for key, val in evidence.items():
        if key in ("urls", "domains", "ips", "handles", "notes"):
            continue
        if val in (None, "", [], {}):
            continue
        parts.append(f"- {key}: {val}")
    return "\n".join(parts) if parts else "(none)"
