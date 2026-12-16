"""Encrypt/decrypt channel secrets at rest (Fernet)."""

from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from koopa.config import get_settings


def _fernet() -> Fernet:
    raw = get_settings().secret_key.encode()
    # Derive a 32-byte url-safe key from whatever KOOPA_SECRET_KEY the operator set.
    digest = hashlib.sha256(raw).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(plain: str) -> str:
    return _fernet().encrypt(plain.encode()).decode()


def decrypt_secret(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise ValueError("cannot decrypt secret; check KOOPA_SECRET_KEY") from exc


def mask_secret(plain: str | None, keep: int = 4) -> str:
    if not plain:
        return ""
    if len(plain) <= keep:
        return "*" * len(plain)
    return "*" * (len(plain) - keep) + plain[-keep:]
