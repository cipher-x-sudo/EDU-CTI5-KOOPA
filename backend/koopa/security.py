"""API keys: ``kpa_<prefix>_<secret>``. Only a SHA-256 hash is stored."""

import hashlib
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


@dataclass(frozen=True)
class Principal:
    tenant_id: uuid.UUID
    key_id: uuid.UUID
    role: Role

    def has(self, role: Role) -> bool:
        return _RANK[self.role] >= _RANK[role]
