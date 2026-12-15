"""FastAPI authentication dependencies and tenant-spoof security logging."""
from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.security import decode_access_token
from app.config import Settings, get_settings
from app.models import UserPrincipal

logger = logging.getLogger("shivaizer.security")

_bearer_scheme = HTTPBearer(auto_error=False)


def detect_and_log_ignored_tenant(
    request: Request,
    authenticated_tenant_id: str,
    extra_body: Mapping[str, Any] | None = None,
    username: str | None = None,
) -> bool:
    """Detect and log any client-supplied tenant hints ignored in favor of verified JWT."""
    header_tenant = request.headers.get("X-Tenant-ID")
    query_tenant = request.query_params.get("tenant_id") or request.query_params.get("tenantId")
    body_tenant = None
    if extra_body:
        body_tenant = extra_body.get("tenant_id") or extra_body.get("tenantId")

    supplied: dict[str, str] = {}
    if header_tenant is not None and str(header_tenant).strip():
        supplied["header_X-Tenant-ID"] = str(header_tenant).strip()
    if query_tenant is not None and str(query_tenant).strip():
        supplied["query_tenant_id"] = str(query_tenant).strip()
    if body_tenant is not None and str(body_tenant).strip():
        supplied["body_tenant_id"] = str(body_tenant).strip()

    spoof_ignored = any(val != authenticated_tenant_id for val in supplied.values())
    if supplied:
        logger.warning(
            "Ignored client-supplied tenant claim(s) path=%s user=%s jwt_tenant=%s "
            "supplied=%s spoof_mismatch=%s",
            request.url.path,
            username or "unknown",
            authenticated_tenant_id,
            supplied,
            spoof_ignored,
        )
    return spoof_ignored


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> UserPrincipal:
    """Validate Bearer JWT and return verified principal.

    Any client-supplied X-Tenant-ID header or payload tenant_id is deliberately
    excluded here; tenant identity comes exclusively from verified JWT claims.
    """
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: missing Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return decode_access_token(credentials.credentials, settings)
    except (jwt.PyJWTError, ValueError) as exc:
        logger.warning("Rejected invalid Bearer token (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
