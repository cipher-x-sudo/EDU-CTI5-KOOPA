"""SMTP send for takedown notices (dry-run aware; injectable for tests)."""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import Protocol

from koopa.config import get_settings

log = logging.getLogger("koopa.takedowns.mail")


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


class RecordingMailSender:
    """Test double that records messages instead of sending."""

    def __init__(self) -> None:
        self.sent: list[EmailMessage] = []

    def send(self, host: str, port: int, user: str, password: str, msg: EmailMessage) -> None:
        self.sent.append(msg)


_mail_sender: MailSender = SmtpMailSender()


def set_mail_sender(sender: MailSender) -> None:
    global _mail_sender
    _mail_sender = sender


def get_mail_sender() -> MailSender:
    return _mail_sender


def send_takedown_email(
    *,
    to_addr: str,
    from_addr: str,
    subject: str,
    body: str,
    dry_run: bool | None = None,
) -> dict[str, str]:
    """Send or dry-run a takedown email. Returns a status dict."""
    settings = get_settings()
    if dry_run is None:
        dry_run = settings.takedown_dry_run
    if dry_run:
        log.info(
            "TAKEDOWN DRY-RUN email to=%s from=%s subject=%s",
            to_addr,
            from_addr,
            subject,
        )
        return {"status": "dry_run", "to": to_addr, "from": from_addr, "subject": subject}

    host = settings.takedown_smtp_host
    if not host:
        raise ValueError("KOOPA_TAKEDOWN_SMTP_HOST is required when dry-run is disabled")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.set_content(body)
    _mail_sender.send(
        host,
        settings.takedown_smtp_port,
        settings.takedown_smtp_user,
        settings.takedown_smtp_password,
        msg,
    )
    return {"status": "sent", "to": to_addr, "from": from_addr, "subject": subject}
