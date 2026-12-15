"""Password hashing (bcrypt) and JWT creation/verification helpers."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, get_args

import bcrypt
import jwt

from app.config import Settings
from app.models import RoleType, TenantId, UserPrincipal

_VALID_TENANTS: frozenset[str] = frozenset(get_args(TenantId))
_VALID_ROLES: frozenset[str] = frozenset(get_args(RoleType))


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt (rejecting inputs exceeding 72 UTF-8 bytes)."""
    encoded = plain_password.encode("utf-8")
    if len(encoded) > 72:
        raise ValueError("Password must not exceed 72 UTF-8 bytes.")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(encoded, salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    encoded = plain_password.encode("utf-8")
    if len(encoded) > 72:
        return False
    try:
        return bcrypt.checkpw(encoded, password_hash.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user: UserPrincipal, settings: Settings) -> tuple[str, int]:
    """Sign an HS256/384/512 JWT containing immutable user, tenant, and role claims."""
    expires_seconds = settings.jwt_expiration_minutes * 60
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": str(user.user_id),
        "username": user.username,
        "full_name": user.full_name,
        "tenant_id": user.tenant_id,
        "tenant_name": user.tenant_name,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=expires_seconds)).timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, expires_seconds


def decode_access_token(token: str, settings: Settings) -> UserPrincipal:
    """Decode and validate a signed JWT into a UserPrincipal."""
    payload = jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["sub", "username", "tenant_id", "role", "exp"]},
    )
    tenant_id: TenantId = payload["tenant_id"]
    role: RoleType = payload["role"]
    if tenant_id not in _VALID_TENANTS:
        raise jwt.InvalidTokenError("Unknown tenant_id claim")
    if role not in _VALID_ROLES:
        raise jwt.InvalidTokenError("Unknown role claim")

    raw_sub = payload["sub"]
    if not isinstance(raw_sub, str) or not raw_sub.isdigit():
        raise jwt.InvalidTokenError("Invalid sub claim")
    user_id = int(raw_sub)
    if user_id <= 0:
        raise jwt.InvalidTokenError("Invalid user_id in sub claim")

    raw_username = payload["username"]
    if not isinstance(raw_username, str) or not raw_username.strip():
        raise jwt.InvalidTokenError("Invalid username claim")
    username = raw_username.strip()

    return UserPrincipal(
        user_id=user_id,
        username=username,
        full_name=str(payload.get("full_name") or username),
        tenant_id=tenant_id,
        tenant_name=str(payload.get("tenant_name") or tenant_id),
        role=role,
    )
