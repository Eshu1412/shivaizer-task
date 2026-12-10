"""Audit log writer persisted in shivaizer_control.audit_logs."""
from __future__ import annotations

from sqlalchemy import text

from app.db.tenant_router import TenantDatabaseRouter
from app.models import UserPrincipal


def record_audit_log(
    router: TenantDatabaseRouter,
    principal: UserPrincipal,
    question: str,
    decision: str,
    planner_mode: str,
    latency_ms: int,
    denial_reason: str | None = None,
    tool_name: str | None = None,
    executed_sql: str | None = None,
    row_count: int = 0,
) -> None:
    """Persist every Copilot request and enforcement outcome to the control-plane DB."""
    stmt = text(
        """
        INSERT INTO audit_logs (
            user_id, username, tenant_id, role, question, decision,
            denial_reason, planner_mode, tool_name, executed_sql, row_count, latency_ms
        ) VALUES (
            :user_id, :username, :tenant_id, :role, :question, :decision,
            :denial_reason, :planner_mode, :tool_name, :executed_sql, :row_count, :latency_ms
        )
        """
    )
    with router.control_engine.begin() as conn:
        conn.execute(
            stmt,
            {
                "user_id": principal.user_id,
                "username": principal.username,
                "tenant_id": principal.tenant_id,
                "role": principal.role,
                "question": question[:2000],
                "decision": decision,
                "denial_reason": denial_reason[:512] if denial_reason else None,
                "planner_mode": planner_mode,
                "tool_name": tool_name,
                "executed_sql": executed_sql,
                "row_count": row_count,
                "latency_ms": latency_ms,
            },
        )
