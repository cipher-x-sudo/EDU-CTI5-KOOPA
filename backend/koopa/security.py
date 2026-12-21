"""API keys (``kpa_<prefix>_<secret>``), user passwords and dashboard sessions.

Keys and session tokens are stored as SHA-256; passwords as scrypt (stdlib, no extra deps).
"""

import base64
import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass

from koopa.core.models.enums import Role

_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}


def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext key, prefix, sha256 hash)."""
    prefix = secrets.token_hex(4)
    key = f"kpa_{prefix}_{secrets.token_urlsafe(32)}"
    return key, prefix, hash_api_key(key)


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


SESSION_PREFIX = "kss_"
_SCRYPT = {"n": 2**14, "r": 8, "p": 1}
MIN_PASSWORD = 10


def generate_session_token() -> tuple[str, str]:
    """Return (plaintext bearer token, sha256 hash)."""
    token = SESSION_PREFIX + secrets.token_urlsafe(32)
    return token, hash_api_key(token)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **_SCRYPT)
    params = f"{_SCRYPT['n']}${_SCRYPT['r']}${_SCRYPT['p']}"
    return f"scrypt${params}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        got = hashlib.scrypt(
            password.encode(),
            salt=base64.b64decode(salt),
            dklen=32,
            n=int(n),
            r=int(r),
            p=int(p),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, base64.b64decode(digest))


def generate_temp_password() -> str:
    return secrets.token_urlsafe(12)


@dataclass(frozen=True)
class Principal:
    tenant_id: uuid.UUID
    key_id: uuid.UUID | None
    role: Role
    user_id: uuid.UUID | None = None  # set when signed in with email/password

    def has(self, role: Role) -> bool:
        return _RANK[self.role] >= _RANK[role]

    @property
    def actor(self) -> str:
        """Who did it, for audit trails: the API key id, or ``user:<id>``."""
        return str(self.key_id) if self.key_id else f"user:{self.user_id}"
