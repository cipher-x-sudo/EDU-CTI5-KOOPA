"""Remediation guidance for dark-web / ransomware findings."""

REMEDIATION: dict[str, dict] = {
    "ransomware-victim": {
        "title": "Respond to a ransomware leak-site listing",
        "priority": "critical",
        "steps": [
            "Verify the claim with the IR / CIRT team before external communications.",
            "Preserve listing evidence (metadata URL + timestamp); never download dumps.",
            "Check Identity Exposure for the same domain (infostealer / credential hits).",
            "Activate the IR playbook: containment, legal, regulator and customer notice.",
            "Monitor the group for updates; treat follow-on posts as the same incident.",
        ],
    },
    "vendor-breach": {
        "title": "Respond to a vendor / supply-chain listing",
        "priority": "high",
        "steps": [
            "Confirm the vendor asset and contract notification / audit rights.",
            "Ask the vendor for IR status; request evidence they did not store your data in scope.",
            "Review shared credentials, SSO trusts and data flows with that vendor.",
            "Watch Identity Exposure for domains tied to the vendor relationship.",
            "Raise criticality temporarily until the vendor closes the incident.",
        ],
    },
    "data-leak-mention": {
        "title": "Triage a data-leak mention",
        "priority": "high",
        "steps": [
            "Confirm whether the mention refers to your organisation or a near-name collision.",
            "If confirmed, treat as a ransomware-victim or vendor-breach playbook.",
            "If rejected, mark the finding false-positive and record the near-miss rationale.",
        ],
    },
    "darkweb-chatter": {
        "title": "Monitor dark-web / Telegram chatter",
        "priority": "medium",
        "steps": [
            "Assess credibility of the channel and whether a concrete listing exists.",
            "Search the ransomware feed for corroborating victim records.",
            "Brief the brand / fraud teams if customer-facing scams are implied.",
        ],
    },
}
