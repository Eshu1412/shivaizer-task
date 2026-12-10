"""Multi-layer SQL AST safety validator powered by sqlglot."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TypeVar

import sqlglot
from sqlglot import exp

from app.models import RoleType
from app.rbac.policy import TABLE_SCHEMAS, RbacAuthorizationError, RbacPolicyEngine, RolePolicy

MAX_ROW_LIMIT = 100
_T = TypeVar("_T", bound=exp.Expression)

FORBIDDEN_TABLES: frozenset[str] = frozenset(
    {
        "users",
        "tenants",
        "audit_logs",
        "information_schema",
        "performance_schema",
        "mysql",
        "sys",
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "sqlite_temp_schema",
        "tables",
        "columns",
        "schemata",
    }
)

FORBIDDEN_FUNCTIONS: frozenset[str] = frozenset(
    {
        "SLEEP",
        "BENCHMARK",
        "LOAD_FILE",
        "USER",
        "CURRENT_USER",
        "SYSTEM_USER",
        "SESSION_USER",
        "DATABASE",
        "SCHEMA",
        "VERSION",
        "UUID",
        "UUID_SHORT",
        "GET_LOCK",
        "RELEASE_LOCK",
        "IS_FREE_LOCK",
        "IS_USED_LOCK",
        "INET_ATON",
        "INET_NTOA",
        "RANDOMBLOB",
        "ZEROBLOB",
        "SQLITE_VERSION",
        "SQLITE_SOURCE_ID",
        "LOAD_EXTENSION",
        "EXEC",
        "EXECUTE",
        "XP_CMDSHELL",
        "PG_SLEEP",
    }
)

_COMMENT_PATTERN = re.compile(r"(--|/\*|\*/|#)")
_DANGEROUS_CALL_PATTERN = re.compile(
    r"\b(SLEEP|BENCHMARK|LOAD_FILE|DATABASE|SCHEMA|VERSION|USER|CURRENT_USER|SYSTEM_USER|SESSION_USER|SQLITE_VERSION|RANDOMBLOB)\s*\(",
    re.I,
)
_OUTFILE_PATTERN = re.compile(r"\bINTO\s+(?:OUTFILE|DUMPFILE)\b", re.I)

# Scope source entry: (kind: "table" | "cte" | "subquery", name, allowed_columns_or_None)
_ScopeSource = tuple[str, str, set[str] | None]


class SqlValidationError(PermissionError):
    """Raised when generated or supplied SQL violates safety or RBAC rules."""


@dataclass(frozen=True)
class ValidatedSqlPlan:
    """Canonical validated MySQL SQL plus optional SQLite transpilation."""

    mysql_sql: str
    sqlite_sql: str
    referenced_tables: tuple[str, ...]


def _strip_single_trailing_semicolon(raw_sql: str) -> str:
    stripped = raw_sql.strip()
    if stripped.endswith(";"):
        stripped = stripped[:-1].rstrip()
    return stripped


def _check_dangerous_nodes(tree: exp.Expression) -> None:
    forbidden_node_types = (
        exp.Insert,
        exp.Update,
        exp.Delete,
        exp.Drop,
        exp.Alter,
        exp.Create,
        exp.Command,
        exp.Union,
        exp.Intersect,
        exp.Except,
        exp.Set,
        exp.Into,
        exp.Lock,
        exp.Use,
        exp.Show,
        exp.Transaction,
        exp.Commit,
        exp.Rollback,
        exp.CurrentUser,
        exp.CurrentSchema,
        exp.SessionUser,
        exp.CurrentVersion,
        exp.Lateral,
    )
    for node in tree.walk():
        if isinstance(node, forbidden_node_types):
            raise SqlValidationError(
                f"Disallowed SQL construct '{type(node).__name__}' detected."
            )
        if isinstance(node, exp.Func):
            candidates = {
                (node.sql_name() or "").upper(),
                (node.name or "").upper(),
                node.this.upper() if isinstance(node.this, str) else "",
            }
            for func_name in candidates:
                if func_name and func_name in FORBIDDEN_FUNCTIONS:
                    raise SqlValidationError(
                        f"Forbidden SQL function '{func_name}' is not permitted."
                    )


def _iter_direct_nodes(select_node: exp.Select, target_type: type[_T]) -> Iterator[_T]:
    """Yield nodes of `target_type` inside `select_node`, stopping at nested Select/CTE/With."""
    stack: list[exp.Expression] = []
    for key, val in select_node.args.items():
        if key in ("with", "with_"):
            continue
        if isinstance(val, exp.Expression):
            stack.append(val)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, exp.Expression):
                    stack.append(item)

    while stack:
        node = stack.pop()
        if isinstance(node, (exp.Select, exp.CTE, exp.With)):
            continue
        if isinstance(node, target_type):
            yield node
        for child in node.iter_expressions():
            stack.append(child)


def _iter_direct_subqueries(select_node: exp.Select) -> Iterator[exp.Select]:
    """Yield nested Select expressions owned by `select_node` outside WITH/FROM/JOIN sources."""
    stack: list[exp.Expression] = []
    for key, val in select_node.args.items():
        if key in ("with", "with_", "from", "from_"):
            continue
        if key == "joins" and isinstance(val, list):
            for join_node in val:
                if isinstance(join_node, exp.Join):
                    for j_key, j_val in join_node.args.items():
                        if j_key == "this":
                            continue
                        if isinstance(j_val, exp.Expression):
                            stack.append(j_val)
                        elif isinstance(j_val, list):
                            stack.extend(x for x in j_val if isinstance(x, exp.Expression))
            continue
        if isinstance(val, exp.Expression):
            stack.append(val)
        elif isinstance(val, list):
            stack.extend(x for x in val if isinstance(x, exp.Expression))

    while stack:
        node = stack.pop()
        if isinstance(node, exp.Select):
            yield node
            continue
        for child in node.iter_expressions():
            stack.append(child)


def _is_order_group_or_having(node: exp.Expression, select_node: exp.Select) -> bool:
    cur = node.parent
    while cur is not None and cur is not select_node:
        if isinstance(cur, (exp.Ordered, exp.Order, exp.Group, exp.Having)):
            return True
        cur = cur.parent
    return False


def _validate_source_node(
    src: exp.Expression,
    alias_override: str | None,
    policy: RolePolicy,
    scope_ctes: dict[str, set[str] | None],
    local_sources: dict[str, _ScopeSource],
    real_tables_seen: list[str],
) -> None:
    while isinstance(src, exp.Subquery):
        inner = src.this
        sub_alias = (src.alias or alias_override or "").lower()
        if not isinstance(inner, exp.Select):
            raise SqlValidationError("Derived table subquery must be a SELECT statement.")
        sub_cols = _validate_select_scope(
            inner,
            policy=policy,
            visible_ctes=scope_ctes,
            enclosing_aliases={},
            real_tables_seen=real_tables_seen,
        )
        key = sub_alias or f"__anon_subquery_{len(local_sources)}"
        if key in local_sources:
            raise SqlValidationError(f"Duplicate table or subquery alias '{key}' in query scope.")
        local_sources[key] = ("subquery", sub_alias or key, sub_cols)
        return

    if not isinstance(src, exp.Table):
        raise SqlValidationError(f"Unsupported FROM/JOIN source '{type(src).__name__}'.")

    if src.db or src.catalog:
        qualifier = ".".join(p for p in (src.catalog, src.db, src.name) if p)
        raise SqlValidationError(f"Database/schema-qualified table '{qualifier}' is forbidden.")

    tbl_name = src.name.lower()
    if not tbl_name:
        raise SqlValidationError("Empty table reference is invalid.")
    if tbl_name in FORBIDDEN_TABLES:
        raise SqlValidationError(f"Access to restricted/system table '{tbl_name}' is forbidden.")

    alias_name = (src.alias or alias_override or src.name).lower()
    if alias_name in local_sources:
        raise SqlValidationError(f"Duplicate table alias '{alias_name}' in query scope.")

    if tbl_name in scope_ctes:
        local_sources[alias_name] = ("cte", tbl_name, scope_ctes[tbl_name])
        return

    if tbl_name not in policy.allowed_tables:
        raise RbacAuthorizationError(
            f"Table '{tbl_name}' is not permitted for role '{policy.role}'."
        )

    if tbl_name not in real_tables_seen:
        real_tables_seen.append(tbl_name)
    allowed_cols = set(policy.allowed_columns.get(tbl_name, ()))
    local_sources[alias_name] = ("table", tbl_name, allowed_cols)


def _validate_select_stars(
    select_node: exp.Select,
    local_sources: dict[str, _ScopeSource],
    effective_sources: dict[str, _ScopeSource],
    policy: RolePolicy,
) -> None:
    for star in _iter_direct_nodes(select_node, exp.Star):
        if isinstance(star.parent, exp.Count):
            continue

        parent = star.parent
        target_tables: list[str] = []
        if isinstance(parent, exp.Column) and parent.table:
            if parent.db or parent.catalog:
                qualifier = ".".join(
                    p for p in (parent.catalog, parent.db, parent.table, "*") if p
                )
                raise SqlValidationError(
                    f"Database/schema-qualified wildcard '{qualifier}' is forbidden."
                )
            alias_key = parent.table.lower()
            if alias_key not in effective_sources:
                raise SqlValidationError(f"Unknown table alias '{parent.table}' in SELECT *.")
            kind, src_name, _ = effective_sources[alias_key]
            if kind == "table":
                target_tables = [src_name]
        else:
            target_tables = [
                src_name for kind, src_name, _ in local_sources.values() if kind == "table"
            ]

        for tbl in target_tables:
            if tbl in TABLE_SCHEMAS:
                all_cols = set(TABLE_SCHEMAS[tbl].keys())
                allowed_cols = set(policy.allowed_columns.get(tbl, ()))
                if allowed_cols != all_cols:
                    raise RbacAuthorizationError(
                        f"SELECT * is forbidden on '{tbl}' for role '{policy.role}' "
                        "because certain columns are restricted."
                    )


def _validate_columns(
    select_node: exp.Select,
    local_sources: dict[str, _ScopeSource],
    effective_sources: dict[str, _ScopeSource],
    policy: RolePolicy,
) -> None:
    local_select_aliases = {
        expr.alias.lower()
        for expr in select_node.expressions
        if isinstance(expr, exp.Alias) and expr.alias
    }
    local_real_tables = [
        src_name for kind, src_name, _ in local_sources.values() if kind == "table"
    ]
    visible_real_tables = list(
        dict.fromkeys(
            src_name for kind, src_name, _ in effective_sources.values() if kind == "table"
        )
    )

    for col in _iter_direct_nodes(select_node, exp.Column):
        if isinstance(col.this, exp.Star):
            continue
        if col.db or col.catalog:
            qualifier = ".".join(p for p in (col.catalog, col.db, col.table, col.name) if p)
            raise SqlValidationError(
                f"Database/schema-qualified column '{qualifier}' is forbidden."
            )

        col_name = col.name.lower()
        if not col_name:
            continue

        if col.table:
            alias_key = col.table.lower()
            if alias_key not in effective_sources:
                raise SqlValidationError(
                    f"Unknown table alias '{col.table}' for column '{col_name}'."
                )
            kind, src_name, allowed_cols = effective_sources[alias_key]
            if kind == "table":
                if col_name not in TABLE_SCHEMAS.get(src_name, {}):
                    raise SqlValidationError(
                        f"Column '{col_name}' does not exist in table '{src_name}'."
                    )
                if allowed_cols is None or col_name not in allowed_cols:
                    raise RbacAuthorizationError(
                        f"Column '{src_name}.{col_name}' is not permitted for role '{policy.role}'."
                    )
            elif allowed_cols is not None and col_name not in allowed_cols:
                raise SqlValidationError(
                    f"Column '{col_name}' does not exist in '{src_name}'."
                )
            continue

        # Unqualified column resolution within this SELECT scope
        is_restricted_in_scope = any(
            col_name in TABLE_SCHEMAS.get(tbl, {})
            and col_name not in policy.allowed_columns.get(tbl, ())
            for tbl in visible_real_tables
        )
        if (
            col_name in local_select_aliases
            and not is_restricted_in_scope
            and _is_order_group_or_having(col, select_node)
        ):
            continue

        matching_local_tables = [
            tbl for tbl in local_real_tables if col_name in TABLE_SCHEMAS.get(tbl, {})
        ]
        if matching_local_tables:
            for tbl in matching_local_tables:
                if col_name not in policy.allowed_columns.get(tbl, ()):
                    raise RbacAuthorizationError(
                        f"Column '{tbl}.{col_name}' is restricted for role '{policy.role}'."
                    )
            continue

        local_virtual_match = any(
            allowed_cols is None or col_name in allowed_cols
            for kind, _, allowed_cols in local_sources.values()
            if kind in ("cte", "subquery")
        )
        if local_virtual_match:
            continue

        matching_enclosing = [
            tbl for tbl in visible_real_tables if col_name in TABLE_SCHEMAS.get(tbl, {})
        ]
        if matching_enclosing:
            for tbl in matching_enclosing:
                if col_name not in policy.allowed_columns.get(tbl, ()):
                    raise RbacAuthorizationError(
                        f"Column '{tbl}.{col_name}' is restricted for role '{policy.role}'."
                    )
            continue

        enclosing_virtual_match = any(
            allowed_cols is None or col_name in allowed_cols
            for kind, _, allowed_cols in effective_sources.values()
            if kind in ("cte", "subquery")
        )
        if enclosing_virtual_match:
            continue

        raise SqlValidationError(
            f"Column '{col_name}' does not exist in referenced tables {visible_real_tables}."
        )


def _compute_select_output_columns(
    select_node: exp.Select,
    local_sources: dict[str, _ScopeSource],
    effective_sources: dict[str, _ScopeSource],
) -> set[str] | None:
    cols: set[str] = set()
    for expr in select_node.expressions:
        if isinstance(expr, exp.Star):
            for _, _, allowed in local_sources.values():
                if allowed is None:
                    return None
                cols.update(allowed)
        elif isinstance(expr, exp.Column) and isinstance(expr.this, exp.Star):
            if expr.table:
                src = effective_sources.get(expr.table.lower())
                if src is None or src[2] is None:
                    return None
                cols.update(src[2])
            else:
                for _, _, allowed in local_sources.values():
                    if allowed is None:
                        return None
                    cols.update(allowed)
        elif isinstance(expr, exp.Alias) and expr.alias:
            cols.add(expr.alias.lower())
        elif isinstance(expr, exp.Column) and expr.name:
            cols.add(expr.name.lower())
    return cols


def _validate_select_scope(
    select_node: exp.Select,
    policy: RolePolicy,
    visible_ctes: dict[str, set[str] | None],
    enclosing_aliases: dict[str, _ScopeSource],
    real_tables_seen: list[str],
) -> set[str] | None:
    scope_ctes = dict(visible_ctes)
    with_clause = select_node.args.get("with") or select_node.args.get("with_")
    if isinstance(with_clause, exp.With):
        for cte in with_clause.expressions:
            alias = cte.alias_or_name.lower()
            if not alias or alias in TABLE_SCHEMAS or alias in FORBIDDEN_TABLES:
                raise SqlValidationError(f"CTE name '{alias}' cannot shadow a table.")
            if alias in scope_ctes:
                raise SqlValidationError(f"Duplicate CTE name '{alias}' is forbidden.")
            if not isinstance(cte.this, exp.Select):
                raise SqlValidationError(f"CTE '{alias}' must be a SELECT statement.")
            cte_cols = _validate_select_scope(
                cte.this,
                policy=policy,
                visible_ctes=scope_ctes,
                enclosing_aliases={},
                real_tables_seen=real_tables_seen,
            )
            scope_ctes[alias] = cte_cols

    local_sources: dict[str, _ScopeSource] = {}
    from_clause = select_node.args.get("from_") or select_node.args.get("from")
    if isinstance(from_clause, exp.From) and from_clause.this is not None:
        _validate_source_node(
            from_clause.this,
            None,
            policy,
            scope_ctes,
            local_sources,
            real_tables_seen,
        )

    for join_node in select_node.args.get("joins") or []:
        if isinstance(join_node, exp.Join) and join_node.this is not None:
            _validate_source_node(
                join_node.this,
                None,
                policy,
                scope_ctes,
                local_sources,
                real_tables_seen,
            )

    effective_sources = {**enclosing_aliases, **local_sources}
    _validate_select_stars(select_node, local_sources, effective_sources, policy)
    _validate_columns(select_node, local_sources, effective_sources, policy)

    for sub_select in _iter_direct_subqueries(select_node):
        _validate_select_scope(
            sub_select,
            policy=policy,
            visible_ctes=scope_ctes,
            enclosing_aliases=effective_sources,
            real_tables_seen=real_tables_seen,
        )

    return _compute_select_output_columns(select_node, local_sources, effective_sources)


def _enforce_limit(tree: exp.Select) -> None:
    limit_node = tree.args.get("limit")
    if limit_node is None:
        tree.set("limit", exp.Limit(expression=exp.Literal.number(MAX_ROW_LIMIT)))
        return

    expr = limit_node.expression
    if isinstance(expr, exp.Literal) and expr.is_int:
        value = int(expr.this)
        if value <= 0 or value > MAX_ROW_LIMIT:
            limit_node.set("expression", exp.Literal.number(MAX_ROW_LIMIT))
    else:
        limit_node.set("expression", exp.Literal.number(MAX_ROW_LIMIT))


def validate_and_compile_sql(raw_sql: str, role: RoleType) -> ValidatedSqlPlan:
    """Validate SQL AST against read-only, single-statement, and RBAC allowlist rules."""
    if not raw_sql or not raw_sql.strip():
        raise SqlValidationError("SQL query is empty.")

    if _COMMENT_PATTERN.search(raw_sql):
        raise SqlValidationError("SQL comments (--, /* */, #) are forbidden.")

    if _OUTFILE_PATTERN.search(raw_sql):
        raise SqlValidationError("INTO OUTFILE / DUMPFILE is forbidden.")

    if _DANGEROUS_CALL_PATTERN.search(raw_sql):
        raise SqlValidationError("Forbidden side-channel or metadata SQL function detected.")

    cleaned_sql = _strip_single_trailing_semicolon(raw_sql)
    if ";" in cleaned_sql:
        try:
            tokens = sqlglot.tokenize(cleaned_sql, read="mysql")
            if any(tok.token_type.name == "SEMICOLON" for tok in tokens):
                raise SqlValidationError("Multiple SQL statements are forbidden.")
        except sqlglot.errors.TokenError as exc:
            raise SqlValidationError(f"Invalid SQL syntax: {exc}") from exc

    try:
        statements = sqlglot.parse(cleaned_sql, read="mysql")
    except sqlglot.errors.ParseError as exc:
        raise SqlValidationError(f"Unparseable SQL: {exc}") from exc

    if len(statements) != 1 or statements[0] is None:
        raise SqlValidationError("Exactly one SELECT statement is required.")

    tree = statements[0]
    if not isinstance(tree, exp.Select):
        raise SqlValidationError(
            f"Only read-only SELECT statements are permitted (got {type(tree).__name__})."
        )

    _check_dangerous_nodes(tree)
    policy = RbacPolicyEngine.get_policy(role)
    real_tables_seen: list[str] = []

    _validate_select_scope(
        tree,
        policy=policy,
        visible_ctes={},
        enclosing_aliases={},
        real_tables_seen=real_tables_seen,
    )

    if not any(t in TABLE_SCHEMAS for t in real_tables_seen):
        raise SqlValidationError("Query must reference at least one permitted ERP table.")

    _enforce_limit(tree)

    mysql_sql = tree.sql(dialect="mysql")
    sqlite_sql = sqlglot.transpile(mysql_sql, read="mysql", write="sqlite")[0]

    return ValidatedSqlPlan(
        mysql_sql=mysql_sql,
        sqlite_sql=sqlite_sql,
        referenced_tables=tuple(t for t in real_tables_seen if t in TABLE_SCHEMAS),
    )
