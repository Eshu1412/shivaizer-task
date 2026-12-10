"""Password hashing (bcrypt) and JWT creation/verification helpers."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import bcrypt
import jwt

from app.config import Settings
from app.models import RoleType, TenantId, UserPrincipal


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user: UserPrincipal, settings: Settings) -> tuple[str, int]:
    """Sign an HS256 JWT containing immutable user, tenant, and role claims."""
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
    if tenant_id not in ("tenant_alpha", "tenant_beta"):
        raise jwt.InvalidTokenError("Unknown tenant_id claim")
    if role not in ("ADMIN", "SALES", "PURCHASE", "VIEWER"):
        raise jwt.InvalidTokenError("Unknown role claim")

    return UserPrincipal(
        user_id=int(payload["sub"]),
        username=str(payload["username"]),
        full_name=str(payload.get("full_name") or payload["username"]),
        tenant_id=tenant_id,
        tenant_name=str(payload.get("tenant_name") or tenant_id),
        role=role,
    )
