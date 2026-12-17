"""Remediation guidance for attack-surface findings."""

REMEDIATION: dict[str, dict] = {
    "new-subdomain": {
        "title": "Review a newly discovered subdomain",
        "priority": "medium",
        "steps": [
            "Confirm the host is intentional (DNS/IT change ticket).",
            "If unexpected, check for subdomain takeover or shadow IT.",
            "Authorise active scanning only when you own the asset.",
        ],
    },
    "exposed-service": {
        "title": "Reduce exposure of an internet-facing service",
        "priority": "high",
        "steps": [
            "Restrict access with firewall, VPN or zero-trust where possible.",
            "Remove admin panels and debug endpoints from the public internet.",
            "Patch the service and enforce TLS.",
        ],
    },
    "vulnerable-service": {
        "title": "Remediate a known vulnerability",
        "priority": "critical",
        "steps": [
            "If listed in CISA KEV, patch or mitigate within vendor timelines.",
            "Validate compensating controls (WAF, virtual patch) if upgrade is delayed.",
            "Re-scan after patch to confirm closure.",
        ],
    },
    "misconfiguration": {
        "title": "Fix a security misconfiguration",
        "priority": "high",
        "steps": [
            "Apply the vendor hardening guide for the detected technology.",
            "Disable unnecessary features and default credentials.",
            "Add monitoring for recurrence.",
        ],
    },
    "email-security": {
        "title": "Improve email authentication posture",
        "priority": "medium",
        "steps": [
            "Publish SPF without +all; keep DNS lookups under the SPF limit.",
            "Deploy DMARC with p=quarantine or p=reject after monitoring.",
            "Enable MTA-STS and TLS-RPT for transport security visibility.",
        ],
    },
    "certificate-issue": {
        "title": "Fix TLS certificate problems",
        "priority": "high",
        "steps": [
            "Renew or re-issue certificates before expiry.",
            "Use publicly trusted CAs and modern key sizes.",
            "Ensure certificate names match served hostnames.",
        ],
    },
    "subdomain-takeover-candidate": {
        "title": "Investigate a potential subdomain takeover",
        "priority": "high",
        "steps": [
            "Identify the dangling CNAME target and whether the cloud resource still exists.",
            "Remove the DNS record or reclaim the target resource — never claim third-party names.",
            "Mark false positives when the provider still serves your tenant content.",
        ],
    },
}
