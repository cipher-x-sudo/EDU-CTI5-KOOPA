"""Masking, hashing and reversible encryption for identity fields (no plaintext at rest)."""

from __future__ import annotations

import hashlib
import re
import uuid

from koopa.alerts.crypto import decrypt_secret, encrypt_secret

_EMAIL_RE = re.compile(r"^([^@]+)@(.+)$")


def mask_email(email: str) -> str:
    email = email.strip()
    m = _EMAIL_RE.match(email)
    if not m:
        return mask_value(email)
    local, domain = m.group(1), m.group(2)
    shown = "*" if len(local) <= 1 else local[0] + "*" * min(len(local) - 1, 6)
    parts = domain.split(".")
    if len(parts) >= 2:
        dom = parts[0]
        dom_shown = dom[0] + "*" * max(len(dom) - 1, 2) if dom else "***"
        domain = ".".join([dom_shown, *parts[1:]])
    return f"{shown}@{domain}"


def mask_value(value: str, keep_end: int = 2) -> str:
    value = value.strip()
    if not value:
        return ""
    if keep_end <= 0:
        return "*" * len(value)
    if len(value) <= keep_end:
        return "*" * len(value)
    return "*" * (len(value) - keep_end) + value[-keep_end:]


def strength_meta(password: str) -> dict[str, int | bool]:
    """Password quality metadata without storing the secret."""
    p = password or ""
    length = len(p)
    lower = any(c.islower() for c in p)
    upper = any(c.isupper() for c in p)
    digit = any(c.isdigit() for c in p)
    special = any(not c.isalnum() for c in p)
    classes = sum([lower, upper, digit, special])
    score = 0
    if length >= 8:
        score += 1
    if length >= 12:
        score += 1
    if classes >= 3:
        score += 1
    if classes >= 4:
        score += 1
    return {
        "length": length,
        "classes": classes,
        "score": min(score, 4),
        "has_upper": upper,
        "has_digit": digit,
        "has_special": special,
    }


def hash_credential(tenant_id: uuid.UUID, plain: str) -> str:
    """Tenant-scoped salted SHA-256 for password reuse detection (never reversible)."""
    if not plain:
        return ""
    payload = f"{tenant_id}:{plain}".encode()
    return hashlib.sha256(payload).hexdigest()


def person_key(tenant_id: uuid.UUID, email: str | None, username: str | None) -> str | None:
    """Stable per-tenant rollup key without storing the identifier."""
    ident = (email or username or "").strip().casefold()
    if not ident:
        return None
    return hashlib.sha256(f"{tenant_id}:person:{ident}".encode()).hexdigest()


def encrypt_reveal_field(plain: str) -> str:
    return encrypt_secret(plain)


def decrypt_reveal_field(token: str) -> str:
    return decrypt_secret(token)
