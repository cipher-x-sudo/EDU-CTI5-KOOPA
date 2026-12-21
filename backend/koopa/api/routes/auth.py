"""Dashboard sign-in: email + password -> bearer session token; the user's workspaces."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select, update

from koopa.api.deps import SignedIn, get_signed_in
from koopa.bus import get_redis
from koopa.core.models import Membership, Tenant, User, UserSession
from koopa.core.models.enums import Role
from koopa.db import system_session
from koopa.security import (
    MIN_PASSWORD,
    generate_session_token,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/v1/auth", tags=["auth"])

SESSION_DAYS = 14
MAX_ATTEMPTS = 10  # failed sign-ins per email per 15 minutes
_DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password")


class LoginIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=500)


class PasswordIn(BaseModel):
    current_password: str = Field(max_length=500)
    new_password: str = Field(min_length=MIN_PASSWORD, max_length=500)


async def _workspaces(user: User) -> list[dict[str, Any]]:
    async with system_session() as s:
        if user.is_platform_admin:
            rows = (await s.execute(select(Tenant).order_by(Tenant.name))).scalars().all()
            roles = dict(
                (
                    await s.execute(
                        select(Membership.tenant_id, Membership.role).where(
                            Membership.user_id == user.id
                        )
                    )
                ).all()
            )
            return [
                {
                    "id": str(t.id),
                    "slug": t.slug,
                    "name": t.name,
                    "role": roles.get(t.id, Role.ADMIN.value),
                }
                for t in rows
            ]
        rows = (
            await s.execute(
                select(Tenant, Membership.role)
                .join(Membership, Membership.tenant_id == Tenant.id)
                .where(Membership.user_id == user.id)
                .order_by(Tenant.name)
            )
        ).all()
        return [{"id": str(t.id), "slug": t.slug, "name": t.name, "role": r} for t, r in rows]


def _user_out(user: User) -> dict[str, Any]:
    return {
        "id": str(user.id),
        "email": user.email,
        "name": user.name,
        "is_platform_admin": user.is_platform_admin,
        "must_change_password": user.must_change_password,
    }


@router.post("/login")
async def login(body: LoginIn) -> dict[str, Any]:
    email = body.email.strip().lower()
    redis = get_redis()
    rl_key = f"koopa:login-fail:{email}"
    if int(await redis.get(rl_key) or 0) >= MAX_ATTEMPTS:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many attempts, wait 15 min")
    async with system_session() as s:
        user = (await s.execute(select(User).where(User.email == email))).scalar_one_or_none()
    ok = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)
    if not ok or user is None or user.disabled_at is not None:
        await redis.incr(rl_key)
        await redis.expire(rl_key, 900)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "wrong email or password")
    await redis.delete(rl_key)
    token, digest = generate_session_token()
    now = datetime.now(UTC)
    expires = now + timedelta(days=SESSION_DAYS)
    async with system_session() as s:
        s.add(UserSession(user_id=user.id, token_hash=digest, expires_at=expires))
        await s.execute(update(User).where(User.id == user.id).values(last_login_at=now))
    return {
        "token": token,
        "expires_at": expires.isoformat(),
        "user": _user_out(user),
        "workspaces": await _workspaces(user),
    }


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(me: SignedIn = Depends(get_signed_in)) -> None:
    async with system_session() as s:
        await s.execute(
            update(UserSession)
            .where(UserSession.id == me.session_id)
            .values(revoked_at=datetime.now(UTC))
        )


@router.get("/me")
async def whoami(me: SignedIn = Depends(get_signed_in)) -> dict[str, Any]:
    async with system_session() as s:
        user = await s.get(User, me.user_id)
    assert user is not None
    return {"user": _user_out(user), "workspaces": await _workspaces(user)}


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(body: PasswordIn, me: SignedIn = Depends(get_signed_in)) -> None:
    async with system_session() as s:
        user = await s.get(User, me.user_id)
        assert user is not None
        if not verify_password(body.current_password, user.password_hash):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "current password is wrong")
        user.password_hash = hash_password(body.new_password)
        user.must_change_password = False
        # Sign out every other session.
        await s.execute(
            update(UserSession)
            .where(UserSession.user_id == user.id, UserSession.id != me.session_id)
            .values(revoked_at=datetime.now(UTC))
        )
