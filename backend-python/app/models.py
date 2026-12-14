"""Pydantic request, response, and domain models."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

RoleType = Literal["ADMIN", "SALES", "PURCHASE", "VIEWER"]
TenantId = Literal["tenant_alpha", "tenant_beta"]


class LoginRequest(BaseModel):
    """User credentials submitted to /api/auth/login."""

    model_config = ConfigDict(extra="allow")

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class UserPrincipal(BaseModel):
    """Verified identity extracted strictly from signed JWT claims."""

    user_id: int
    username: str
    full_name: str
    tenant_id: TenantId
    tenant_name: str
    role: RoleType


class TokenResponse(BaseModel):
    """JWT access token and principal metadata returned after login."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserPrincipal


class CopilotQueryRequest(BaseModel):
    """Natural-language query payload.

    Extra fields (such as spoofed ``tenant_id``) are accepted and explicitly
    ignored by backend dependencies so tenant isolation relies solely on JWT.
    """

    model_config = ConfigDict(extra="allow")

    question: str = Field(..., min_length=1, max_length=1000)


class ExecutionTrace(BaseModel):
    """Sanitized RBAC and SQL execution trace surfaced in the dashboard."""

    tenant_id: str
    tenant_name: str
    role: str
    allowed_tables: list[str]
    restricted_columns: list[str]
    planner_mode: str
    tool_name: str | None = None
    validated_sql: str | None = None
    row_count: int = 0
    latency_ms: int = 0
    spoof_ignored: bool = False
    decision: Literal["ALLOWED", "DENIED"]
    denial_reason: str | None = None


class CopilotQueryResponse(BaseModel):
    """Structured response returned by /api/copilot/query."""

    summary: str
    columns: list[str]
    rows: list[dict[str, Any]]
    trace: ExecutionTrace


class SamplePrompt(BaseModel):
    """Suggested sample prompt shown in the Angular Copilot UI."""

    label: str
    domain: str
    question: str
    expected_outcome: str


class SqlWriteRequest(BaseModel):
    """Raw SQL write (INSERT/UPDATE/DELETE) payload."""

    model_config = ConfigDict(extra="allow")

    sql: str = Field(..., min_length=1, max_length=4000)


class SqlWriteResponse(BaseModel):
    """Structured response returned by /api/copilot/write."""

    operation: str
    target_table: str
    affected_rows: int
    validated_sql: str
    trace: ExecutionTrace


class WriteParseRequest(BaseModel):
    """Natural-language write prompt to be parsed by the LLM."""

    model_config = ConfigDict(extra="allow")

    question: str = Field(..., min_length=1, max_length=1000)


class WriteParseResponse(BaseModel):
    """Structured table, operation, and extracted field values from LLM."""

    table: str
    operation: Literal["INSERT", "UPDATE", "DELETE"]
    values: dict[str, str]
    matches: list[dict[str, Any]] = Field(default_factory=list)
    where_clause: str = ""
    update_column: str = ""
    update_value: str = ""
