"""Suggested remediation steps per exposure category (shown in the API/UI)."""

from typing import Any

REMEDIATION: dict[str, dict[str, Any]] = {
    "leaked-credential": {
        "title": "Reset exposed credentials",
        "steps": [
            "Force a password reset for the affected account and revoke active sessions.",
            "Check sign-in logs for suspicious access since the estimated leak date.",
            "Enable MFA if not already required for the application.",
        ],
        "priority": "high",
    },
    "infostealer-infection": {
        "title": "Respond to endpoint compromise",
        "steps": [
            (
                "Isolate the endpoint and run an EDR sweep for "
                "infostealer families (RedLine, Raccoon, etc.)."
            ),
            "Rotate all credentials saved in the browser or password manager on that device.",
            "Review corporate SSO and VPN logs for misuse after the infection timestamp.",
        ],
        "priority": "critical",
    },
    "session-cookie-exposure": {
        "title": "Invalidate hijackable sessions",
        "steps": [
            (
                "Revoke active sessions for the affected application and "
                "rotate session secrets if applicable."
            ),
            "Shorten session lifetime and require step-up authentication for sensitive actions.",
            "Block sign-ins from unexpected geographies until the user re-authenticates.",
        ],
        "priority": "critical",
    },
    "breach-exposure": {
        "title": "Breach follow-up",
        "steps": [
            "Confirm whether the account is still active and enforce a password reset.",
            "Audit password reuse across corporate applications.",
            "Monitor for credential-stuffing against SSO and webmail.",
        ],
        "priority": "medium",
    },
    "secret-leak": {
        "title": "Rotate leaked secret",
        "steps": [
            "Revoke the exposed API key, token or private key immediately.",
            "Audit repository history and remove the secret from all branches (BFG/git filter).",
            "Enable secret scanning on the repository and pre-commit hooks.",
        ],
        "priority": "high",
    },
    "vip-exposure": {
        "title": "Executive / VIP protection",
        "steps": [
            "Engage the VIP user directly for credential rotation and device inspection.",
            "Increase monitoring on their accounts and associated delegates.",
            "Brief security leadership and consider enhanced EDR on executive endpoints.",
        ],
        "priority": "critical",
    },
}
