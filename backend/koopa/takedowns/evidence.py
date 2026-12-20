"""Evidence pack builders (JSON + plain text; optional zip)."""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any


def build_evidence_pack(request: Any, events: list[Any] | None = None) -> dict[str, Any]:
    """Public evidence pack — no internal secrets; reference instead of raw UUIDs for display."""
    return {
        "reference": request.reference,
        "target": request.target,
        "target_type": request.target_type,
        "reason": request.reason,
        "provider": {
            "kind": request.provider_kind,
            "name": request.provider_name,
            "contact": request.abuse_contact,
            "source": request.contact_source,
        },
        "status": request.status,
        "report_subject": request.report_subject,
        "report_body": request.report_body,
        "evidence": dict(request.evidence or {}),
        "submitted_at": request.submitted_at.isoformat() if request.submitted_at else None,
        "sla_due_at": request.sla_due_at.isoformat() if request.sla_due_at else None,
        "timeline": [
            {
                "type": e.event_type,
                "actor": e.actor,
                "details": dict(e.details or {}),
                "at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in (events or [])
        ],
    }


def evidence_text(pack: dict[str, Any]) -> str:
    lines = [
        f"KOOPA takedown evidence — {pack.get('reference')}",
        f"Target: {pack.get('target')} ({pack.get('target_type')})",
        f"Reason: {pack.get('reason')}",
        f"Status: {pack.get('status')}",
        f"Provider: {pack.get('provider', {}).get('name')} "
        f"<{pack.get('provider', {}).get('contact')}>",
        "",
        "Report subject:",
        str(pack.get("report_subject") or ""),
        "",
        "Report body:",
        str(pack.get("report_body") or ""),
        "",
        "Evidence JSON:",
        json.dumps(pack.get("evidence") or {}, indent=2, default=str),
    ]
    return "\n".join(lines) + "\n"


def evidence_zip_bytes(pack: dict[str, Any], *, screenshot: bytes | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("evidence.json", json.dumps(pack, indent=2, default=str))
        zf.writestr("evidence.txt", evidence_text(pack))
        zf.writestr("report.txt", str(pack.get("report_body") or ""))
        if screenshot:
            zf.writestr("screenshot.png", screenshot)
    return buf.getvalue()
