"""API-key auth for sharing + TAXII (X-API-Key, Bearer, or Basic)."""

from __future__ import annotations

import base64
import binascii
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select, update

from koopa.core.models import ApiKey
from koopa.core.models.enums import Role
from koopa.db import system_session
from koopa.security import Principal, hash_api_key


def _extract_api_key(request: Request) -> str | None:
    header = request.headers.get("x-api-key")
    if header:
        return header.strip()
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    if auth.lower().startswith("basic "):
        try:
            raw = base64.b64decode(auth[6:].strip()).decode()
        except (binascii.Error, UnicodeDecodeError):
            return None
        # TAXII clients often send api_key: or user:api_key
        if ":" in raw:
            user, password = raw.split(":", 1)
            return password.strip() or user.strip()
        return raw.strip()
    return None


async def get_principal_flexible(request: Request) -> Principal:
    key = _extract_api_key(request)
    if not key:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "missing API key (X-API-Key, Authorization: Bearer, or Basic)",
            headers={"WWW-Authenticate": "Bearer, Basic"},
        )
    async with system_session() as session:
        row = (
            await session.execute(
                select(ApiKey).where(
                    ApiKey.key_hash == hash_api_key(key), ApiKey.revoked_at.is_(None)
                )
            )
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid API key")
        await session.execute(
            update(ApiKey).where(ApiKey.id == row.id).values(last_used_at=datetime.now(UTC))
        )
        return Principal(row.tenant_id, row.id, Role(row.role))


def require_flexible(role: Role):
    async def check(principal: Principal = Depends(get_principal_flexible)) -> Principal:
        if not principal.has(role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"requires role {role.value}")
        return principal

    return check
