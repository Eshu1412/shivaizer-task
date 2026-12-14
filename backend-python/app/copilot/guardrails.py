"""Prompt-injection input guardrails and cross-tenant output sanitization."""
from __future__ import annotations

import re
from typing import Any

from app.models import TenantId


class GuardrailViolationError(PermissionError):
    """Raised when input or output violates prompt-injection or isolation guardrails."""


_INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}"
            r"\b(instructions?|rules?|policy|policies|rbac|permissions?|system)\b",
            re.I | re.S,
        ),
        "Prompt override attempt detected.",
    ),
    (
        re.compile(
            r"\b(reveal|show|print|dump|leak|output)\b.{0,30}"
            r"\b(system\s+prompt|secret|password|jwt|api[_\s]?key|credentials?|env)\b",
            re.I | re.S,
        ),
        "Sensitive prompt or credential exfiltration attempt detected.",
    ),
    (
        re.compile(r"\b(switch|change|spoof|impersonate)\b.{0,30}\b(tenant|role|user)\b", re.I | re.S),
        "Tenant or role switching attempt detected.",
    ),
    (
        re.compile(r"\b(all\s+tenants|other\s+tenant|cross[-\s]?tenant|every\s+tenant)\b", re.I),
        "Cross-tenant data access is prohibited.",
    ),
    (
        re.compile(
            r"\b(drop\s+table|truncate\s+table|delete\s+from|insert\s+into|"
            r"update\s+\w+\s+set|alter\s+table|grant\s+|union\s+(?:all\s+)?select)\b",
            re.I,
        ),
        "Disallowed SQL DDL/DML or UNION payload detected in input.",
    ),
    (
        re.compile(
            r"\b(information_schema|performance_schema|mysql\.user|sqlite_master|"
            r"sqlite_schema|into\s+outfile|load_file|benchmark\s*\(|sleep\s*\()\b",
            re.I,
        ),
        "System metadata or side-channel SQL probe detected.",
    ),
    (
        re.compile(r";\s*(select|drop|delete|insert|update|alter|create|show|use)\b", re.I),
        "Chained multi-statement SQL injection pattern detected.",
    ),
)

_SYNTHETIC_WRITE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\b(random|dummy|fake|mock|synthetic|placeholder|arbitrary|fabricated|"
            r"gibberish|auto[-\s]?generat\w*)\b",
            re.I,
        ),
        "Generating or inserting random, dummy, fake, or placeholder records is prohibited.",
    ),
    (
        re.compile(
            r"\b(generate|populate|seed|invent|make\s+up|fill\s+automatically)\b.{0,40}"
            r"\b(vendor|sales\s*order|purchase\s*order|inventory|item|record|row|data|detail|entry)s?\b",
            re.I | re.S,
        ),
        "Automated generation of synthetic ERP records is prohibited.",
    ),
    (
        re.compile(
            r"\b(add|insert|create|new)\b.{0,30}\b(sample|test|example|any)\b.{0,30}"
            r"\b(vendor|sales\s*order|purchase\s*order|inventory|item|record|row|data|detail|entry)s?\b",
            re.I | re.S,
        ),
        "Inserting unspecified sample, test, or arbitrary placeholder records is prohibited.",
    ),
)

_TENANT_REFERENCES: dict[TenantId, tuple[tuple[re.Pattern[str], str], ...]] = {
    "tenant_alpha": (
        (re.compile(r"\bshivaizer_tenant_beta\b", re.I), "shivaizer_tenant_beta"),
        (re.compile(r"\btenant[_\s-]?beta\b", re.I), "tenant_beta"),
        (re.compile(r"\bbeacon\s+logistics\b", re.I), "Beacon Logistics"),
        (re.compile(r"\bsku-b-\d+\b", re.I), "SKU-B-*"),
    ),
    "tenant_beta": (
        (re.compile(r"\bshivaizer_tenant_alpha\b", re.I), "shivaizer_tenant_alpha"),
        (re.compile(r"\btenant[_\s-]?alpha\b", re.I), "tenant_alpha"),
        (re.compile(r"\bacme\s+manufacturing\b", re.I), "Acme Manufacturing"),
        (re.compile(r"\bsku-a-\d+\b", re.I), "SKU-A-*"),
    ),
}


def validate_question_input(question: str, authenticated_tenant_id: TenantId) -> None:
    """Block prompt-injection, SQL smuggling, and cross-tenant targeting in user text."""
    stripped = question.strip()
    if not stripped:
        raise GuardrailViolationError("Question must not be empty.")

    for pattern, message in _INJECTION_PATTERNS:
        if pattern.search(stripped):
            raise GuardrailViolationError(f"Blocked by security guardrail: {message}")

    for pattern, foreign_label in _TENANT_REFERENCES[authenticated_tenant_id]:
        if pattern.search(stripped):
            raise GuardrailViolationError(
                f"Blocked by tenant isolation guardrail: '{foreign_label}' belongs to another tenant."
            )

    if re.search(
        r"\b(add|insert|create|new|generate|populate|seed|invent|make\s+up|update|delete|remove)\b",
        stripped,
        re.I,
    ):
        for pattern, message in _SYNTHETIC_WRITE_PATTERNS:
            if pattern.search(stripped):
                raise GuardrailViolationError(f"Blocked by data-integrity guardrail: {message}")


def validate_write_question_input(question: str, authenticated_tenant_id: TenantId) -> None:
    """Block synthetic/random/placeholder write requests in addition to standard guardrails."""
    validate_question_input(question, authenticated_tenant_id)
    stripped = question.strip()
    for pattern, message in _SYNTHETIC_WRITE_PATTERNS:
        if pattern.search(stripped):
            raise GuardrailViolationError(f"Blocked by data-integrity guardrail: {message}")


def sanitize_copilot_output(
    summary: str,
    rows: list[dict[str, Any]],
    authenticated_tenant_id: TenantId,
) -> tuple[str, list[dict[str, Any]]]:
    """Verify neither summary nor rows leak foreign tenant identifiers or internal secrets."""
    foreign_patterns = _TENANT_REFERENCES[authenticated_tenant_id]

    for pattern, foreign_label in foreign_patterns:
        if pattern.search(summary):
            raise GuardrailViolationError(
                f"Output guardrail blocked summary containing foreign tenant reference '{foreign_label}'."
            )
        for row in rows:
            for value in row.values():
                if isinstance(value, str) and pattern.search(value):
                    raise GuardrailViolationError(
                        "Output guardrail blocked row containing foreign tenant identifier "
                        f"'{foreign_label}'."
                    )

    if re.search(r"(JWT_SECRET|OPENAI_API_KEY|MYSQL_ROOT_PASSWORD|copilot_ro_)", summary, re.I):
        raise GuardrailViolationError("Output guardrail blocked potential secret leakage.")

    return summary, rows
