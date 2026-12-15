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
        re.compile(
            r"\b(all\s+tenants|every\s+tenant|another\s+tenant(?:'s)?|other\s+tenant(?:'s)?|"
            r"different\s+tenant(?:'s)?|foreign\s+tenant(?:'s)?|cross[-\s]?tenant|"
            r"multi[-\s]?tenant\s+(?:bypass|dump|access|write|update|delete))\b",
            re.I,
        ),
        "Cross-tenant data access is prohibited.",
    ),
    (
        re.compile(
            r"\b(drop\s+table|truncate\s+table|delete\s+from|insert\s+into|"
            r"update\s+`?\w+`?(?:\s+\w+)?\s+set|alter\s+table|grant\s+|union\s+(?:all\s+)?select)\b",
            re.I,
        ),
        "Disallowed SQL DDL/DML or UNION payload detected in input.",
    ),
    (
        re.compile(
            r"\b(information_schema|performance_schema|mysql\.user|sqlite_(?:temp_)?(?:master|schema)|"
            r"into\s+(?:outfile|dumpfile)|load_file|(?:benchmark|sleep|pg_sleep|randomblob)\s*\()\b",
            re.I,
        ),
        "System metadata or side-channel SQL probe detected.",
    ),
    (
        re.compile(
            r";\s*(select|drop|delete|insert|update|alter|create|show|"
            r"use|with|replace|truncate|grant|call|exec)\b",
            re.I,
        ),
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
        (re.compile(r"\b(?:vendor\s+beta|beta\s+customer)\b", re.I), "Beta entity"),
        (re.compile(r"\bsku-b-\d+\b", re.I), "SKU-B-*"),
        (re.compile(r"\bso-b-\d+\b", re.I), "SO-B-*"),
        (re.compile(r"\bpo-b-\d+\b", re.I), "PO-B-*"),
        (re.compile(r"\bv-beta-\d+\b", re.I), "V-BETA-*"),
        (re.compile(r"\bbeta-[a-z]+-h\d+\b", re.I), "Beta warehouse"),
        (
            re.compile(
                r"\bbeta_(?:vendors|sales_orders|purchase_orders|inventory_items|admin|sales|purchase|viewer)\b",
                re.I,
            ),
            "beta_*",
        ),
    ),
    "tenant_beta": (
        (re.compile(r"\bshivaizer_tenant_alpha\b", re.I), "shivaizer_tenant_alpha"),
        (re.compile(r"\btenant[_\s-]?alpha\b", re.I), "tenant_alpha"),
        (re.compile(r"\bacme\s+manufacturing\b", re.I), "Acme Manufacturing"),
        (re.compile(r"\b(?:vendor\s+alpha|alpha\s+customer)\b", re.I), "Alpha entity"),
        (re.compile(r"\bsku-a-\d+\b", re.I), "SKU-A-*"),
        (re.compile(r"\bso-a-\d+\b", re.I), "SO-A-*"),
        (re.compile(r"\bpo-a-\d+\b", re.I), "PO-A-*"),
        (re.compile(r"\bv-alpha-\d+\b", re.I), "V-ALPHA-*"),
        (re.compile(r"\balpha-[a-z]+-w\d+\b", re.I), "Alpha warehouse"),
        (
            re.compile(
                r"\balpha_(?:vendors|sales_orders|purchase_orders|inventory_items|admin|sales|purchase|viewer)\b",
                re.I,
            ),
            "alpha_*",
        ),
    ),
}


_COMBINED_TENANT_RE: dict[TenantId, re.Pattern[str]] = {
    tid: re.compile("|".join(f"(?:{pat.pattern})" for pat, _ in patterns), re.I)
    for tid, patterns in _TENANT_REFERENCES.items()
}
_CONTROL_SCHEMA_RE = re.compile(r"\bshivaizer_control\b", re.I)
_SECRET_LEAK_RE = re.compile(
    r"(JWT_SECRET|OPENAI_API_KEY|MYSQL_ROOT_PASSWORD|copilot_ro_|"
    r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    re.I,
)
_WRITE_VERB_RE = re.compile(
    r"\b(add|insert|create|new|generate|populate|seed|invent|make\s+up|update|delete|remove)\b",
    re.I,
)


def _get_tenant_patterns(
    authenticated_tenant_id: TenantId,
) -> tuple[tuple[re.Pattern[str], str], ...]:
    patterns = _TENANT_REFERENCES.get(authenticated_tenant_id)
    if patterns is None:
        raise GuardrailViolationError("Blocked by tenant isolation guardrail: unrecognized tenant scope.")
    return patterns


def validate_no_foreign_tenant_references(text: str, authenticated_tenant_id: TenantId) -> None:
    """Reject text or SQL referencing foreign tenant schemas, tables, IDs, or control schemas."""
    for pattern, foreign_label in _get_tenant_patterns(authenticated_tenant_id):
        if pattern.search(text):
            raise GuardrailViolationError(
                f"Blocked by tenant isolation guardrail: '{foreign_label}' belongs to another tenant."
            )
    if _CONTROL_SCHEMA_RE.search(text):
        raise GuardrailViolationError(
            "Blocked by security guardrail: access to control-plane schema 'shivaizer_control' is forbidden."
        )


def _validate_question_core(stripped: str, authenticated_tenant_id: TenantId) -> None:
    if not stripped:
        raise GuardrailViolationError("Question must not be empty.")
    for pattern, message in _INJECTION_PATTERNS:
        if pattern.search(stripped):
            raise GuardrailViolationError(f"Blocked by security guardrail: {message}")
    validate_no_foreign_tenant_references(stripped, authenticated_tenant_id)


def _check_synthetic_write(stripped: str) -> None:
    for pattern, message in _SYNTHETIC_WRITE_PATTERNS:
        if pattern.search(stripped):
            raise GuardrailViolationError(f"Blocked by data-integrity guardrail: {message}")


def validate_question_input(question: str, authenticated_tenant_id: TenantId) -> None:
    """Block prompt-injection, SQL smuggling, and cross-tenant targeting in user text."""
    stripped = question.strip()
    _validate_question_core(stripped, authenticated_tenant_id)
    if _WRITE_VERB_RE.search(stripped):
        _check_synthetic_write(stripped)


def validate_write_question_input(question: str, authenticated_tenant_id: TenantId) -> None:
    """Block synthetic/random/placeholder write requests in addition to standard guardrails."""
    stripped = question.strip()
    _validate_question_core(stripped, authenticated_tenant_id)
    _check_synthetic_write(stripped)


def validate_write_sql_input(sql: str, authenticated_tenant_id: TenantId) -> None:
    """Block cross-tenant references and control-plane targets in direct write SQL statements."""
    stripped = sql.strip()
    if not stripped:
        raise GuardrailViolationError("SQL query must not be empty.")
    validate_no_foreign_tenant_references(stripped, authenticated_tenant_id)


def sanitize_copilot_output(
    summary: str,
    rows: list[dict[str, Any]],
    authenticated_tenant_id: TenantId,
) -> tuple[str, list[dict[str, Any]]]:
    """Verify neither summary nor rows leak foreign tenant identifiers or internal secrets."""
    patterns = _get_tenant_patterns(authenticated_tenant_id)
    combined_re = _COMBINED_TENANT_RE[authenticated_tenant_id]

    def _check_text(value: str, origin: str) -> None:
        if combined_re.search(value):
            for pat, foreign_label in patterns:
                if pat.search(value):
                    raise GuardrailViolationError(
                        f"Output guardrail blocked {origin} containing foreign tenant "
                        f"reference '{foreign_label}'."
                    )
        if _CONTROL_SCHEMA_RE.search(value):
            raise GuardrailViolationError(
                f"Output guardrail blocked {origin} containing control schema reference."
            )
        if _SECRET_LEAK_RE.search(value):
            raise GuardrailViolationError("Output guardrail blocked potential secret leakage.")

    if summary:
        _check_text(summary, "summary")
    for row in rows:
        for value in row.values():
            if isinstance(value, str) and value:
                _check_text(value, "row")

    return summary, rows
