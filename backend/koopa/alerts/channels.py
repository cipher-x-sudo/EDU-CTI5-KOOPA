"""Outbound delivery for webhook, Slack and email channels."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Protocol

import httpx

from koopa.alerts.crypto import decrypt_secret
from koopa.alerts.models import AlertChannel
from koopa.alerts.ssrf import validate_webhook_url
from koopa.config import get_settings

log = logging.getLogger("koopa.alerts")


@dataclass
class AlertMessage:
    title: str
    severity: str
    risk_score: int
    module: str
    category: str
    asset: str | None
    first_seen: str | None
    last_seen: str | None
    finding_url: str
    kind: str
    text: str


class MailSender(Protocol):
    def send(self, host: str, port: int, user: str, password: str, msg: EmailMessage) -> None: ...


class SmtpMailSender:
    def send(self, host: str, port: int, user: str, password: str, msg: EmailMessage) -> None:
        context = ssl.create_default_context()
        with smtplib.SMTP(host, port, timeout=get_settings().alerts_http_timeout) as smtp:
            smtp.starttls(context=context)
            if user:
                smtp.login(user, password)
            smtp.send_message(msg)


_mail_sender: MailSender = SmtpMailSender()


def set_mail_sender(sender: MailSender) -> None:
    global _mail_sender
    _mail_sender = sender


def build_message(
    *,
    title: str,
    severity: str,
    risk_score: int,
    module: str,
    category: str,
    asset: str | None,
    first_seen: str | None,
    last_seen: str | None,
    finding_id: str | None,
    kind: str,
) -> AlertMessage:
    base = get_settings().public_url.rstrip("/")
    url = f"{base}/app/#/findings"
    if finding_id:
        url = f"{base}/app/#/findings?id={finding_id}"
    lines = [
        f"[{severity.upper()}] {title}",
        f"Change: {kind} · risk {risk_score} · {module}/{category}",
    ]
    if asset:
        lines.append(f"Asset: {asset}")
    if first_seen or last_seen:
        lines.append(f"Seen: {first_seen or '—'} → {last_seen or '—'}")
    lines.append(f"Open: {url}")
    return AlertMessage(
        title=title,
        severity=severity,
        risk_score=risk_score,
        module=module,
        category=category,
        asset=asset,
        first_seen=first_seen,
        last_seen=last_seen,
        finding_url=url,
        kind=kind,
        text="\n".join(lines),
    )


def _secret(channel: AlertChannel, key: str) -> str:
    raw = (channel.secrets or {}).get(key)
    if not raw:
        return ""
    return decrypt_secret(raw)


async def deliver(channel: AlertChannel, message: AlertMessage, client: httpx.AsyncClient) -> None:
    if channel.type == "webhook":
        await _webhook(channel, message, client)
    elif channel.type == "slack":
        await _slack(channel, message, client)
    elif channel.type == "email":
        _email(channel, message)
    else:
        raise ValueError(f"unsupported channel type: {channel.type}")


async def _webhook(channel: AlertChannel, message: AlertMessage, client: httpx.AsyncClient) -> None:
    url = validate_webhook_url(_secret(channel, "url") or (channel.config or {}).get("url", ""))
    body = {
        "kind": message.kind,
        "title": message.title,
        "severity": message.severity,
        "risk_score": message.risk_score,
        "module": message.module,
        "category": message.category,
        "asset": message.asset,
        "first_seen": message.first_seen,
        "last_seen": message.last_seen,
        "url": message.finding_url,
        "text": message.text,
    }
    raw = json.dumps(body, separators=(",", ":"), default=str).encode()
    headers = {"content-type": "application/json"}
    signing = _secret(channel, "signing_secret") or (channel.config or {}).get("signing_secret")
    if signing:
        sig = hmac.new(signing.encode(), raw, hashlib.sha256).hexdigest()
        headers["X-Koopa-Signature"] = f"sha256={sig}"
    timeout = get_settings().alerts_http_timeout
    resp = await client.post(url, content=raw, headers=headers, timeout=timeout)
    resp.raise_for_status()


async def _slack(channel: AlertChannel, message: AlertMessage, client: httpx.AsyncClient) -> None:
    url = validate_webhook_url(
        _secret(channel, "webhook_url") or (channel.config or {}).get("webhook_url", "")
    )
    body = {"text": message.text}
    timeout = get_settings().alerts_http_timeout
    resp = await client.post(url, json=body, timeout=timeout)
    resp.raise_for_status()


def _email(channel: AlertChannel, message: AlertMessage) -> None:
    cfg = channel.config or {}
    host = cfg.get("smtp_host") or ""
    port = int(cfg.get("smtp_port") or 587)
    user = cfg.get("smtp_user") or ""
    password = _secret(channel, "smtp_password")
    mail_from = cfg.get("from") or user
    mail_to = cfg.get("to") or ""
    if not host or not mail_to or not mail_from:
        raise ValueError("email channel needs smtp_host, from and to")
    msg = EmailMessage()
    msg["Subject"] = f"[KOOPA {message.severity}] {message.title}"
    msg["From"] = mail_from
    msg["To"] = mail_to
    msg.set_content(message.text)
    _mail_sender.send(host, port, user, password, msg)


def channel_public_config(channel: AlertChannel) -> dict[str, Any]:
    """API-safe view: secrets masked, never plaintext."""
    from koopa.alerts.crypto import mask_secret

    secrets_out: dict[str, str] = {}
    for k, v in (channel.secrets or {}).items():
        try:
            plain = decrypt_secret(v) if v else ""
        except ValueError:
            plain = ""
        secrets_out[k] = mask_secret(plain)
    # Also mask any accidental secret keys left in config
    cfg = dict(channel.config or {})
    for key in ("url", "webhook_url", "smtp_password", "signing_secret"):
        if key in cfg and isinstance(cfg[key], str):
            cfg[key] = mask_secret(cfg[key])
    return {
        "id": str(channel.id),
        "type": channel.type,
        "name": channel.name,
        "enabled": channel.enabled,
        "config": cfg,
        "secrets": secrets_out,
        "created_at": channel.created_at,
        "updated_at": channel.updated_at,
    }


def pack_secrets(
    type_: str, secrets: dict[str, str] | None, config: dict[str, Any]
) -> tuple[dict, dict]:
    """Move secret fields into encrypted ``secrets``; leave non-secrets in ``config``."""
    from koopa.alerts.crypto import encrypt_secret

    secrets = dict(secrets or {})
    cfg = dict(config or {})
    secret_keys = {
        "webhook": ("url", "signing_secret"),
        "slack": ("webhook_url",),
        "email": ("smtp_password",),
    }.get(type_, ())
    out_secrets: dict[str, str] = {}
    for key in secret_keys:
        val = secrets.get(key) or cfg.pop(key, None)
        if val:
            out_secrets[key] = encrypt_secret(str(val))
    # Validate URL fields early when present
    for key in ("url", "webhook_url"):
        if key in out_secrets:
            # decrypt to validate
            from koopa.alerts.crypto import decrypt_secret as dec

            validate_webhook_url(dec(out_secrets[key]))
        elif key in cfg:
            validate_webhook_url(str(cfg[key]))
    if type_ in ("webhook", "slack"):
        # require a URL somewhere
        has = "url" in out_secrets or "webhook_url" in out_secrets
        if not has:
            raise ValueError(f"{type_} channel requires a webhook URL")
    if type_ == "email":
        for req in ("smtp_host", "to", "from"):
            if not cfg.get(req):
                raise ValueError(f"email channel requires config.{req}")
    return cfg, out_secrets
