"""Authentication endpoints (/api/auth/login, /api/auth/me)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import text

from app.auth.dependencies import detect_and_log_ignored_tenant, get_current_user
from app.auth.security import create_access_token, verify_password
from app.config import Settings, get_settings
from app.db.seed_data import DEMO_PASSWORD_HASH
from app.db.tenant_router import TenantDatabaseRouter
from app.models import LoginRequest, TokenResponse, UserPrincipal

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    """Authenticate against shivaizer_control.users and issue a tenant-scoped JWT."""
    cleaned_username = payload.username.strip()
    if not cleaned_username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    db_router: TenantDatabaseRouter = request.app.state.db_router
    stmt = text(
        """
        SELECT u.id AS user_id, u.username, u.password_hash, u.full_name,
               u.tenant_id, t.tenant_name, u.role, u.is_active
        FROM users u
        JOIN tenants t ON t.tenant_id = u.tenant_id
        WHERE u.username = :username
        """
    )
    with db_router.control_engine.connect() as conn:
        row = conn.execute(stmt, {"username": cleaned_username}).mappings().first()

    # Always run bcrypt verify even when user is missing/inactive to prevent timing enumeration.
    stored_hash = str(row["password_hash"]) if row is not None else DEMO_PASSWORD_HASH
    password_ok = verify_password(payload.password, stored_hash)
    if row is None or not bool(row["is_active"]) or not password_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    principal = UserPrincipal(
        user_id=int(row["user_id"]),
        username=str(row["username"]),
        full_name=str(row["full_name"]),
        tenant_id=row["tenant_id"],
        tenant_name=str(row["tenant_name"]),
        role=row["role"],
    )
    detect_and_log_ignored_tenant(
        request,
        principal.tenant_id,
        extra_body=payload.model_extra,
        username=principal.username,
    )
    access_token, expires_in = create_access_token(principal, settings)
    return TokenResponse(access_token=access_token, expires_in=expires_in, user=principal)


@router.get("/me", response_model=UserPrincipal)
def read_current_user(
    request: Request,
    principal: UserPrincipal = Depends(get_current_user),
) -> UserPrincipal:
    """Return verified claims from the caller's JWT."""
    detect_and_log_ignored_tenant(request, principal.tenant_id, username=principal.username)
    return principal
