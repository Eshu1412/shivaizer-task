"""Declarative RBAC policy engine enforcing table, column, and tool allowlists."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.models import RoleType

TABLE_SCHEMAS: dict[str, dict[str, str]] = {
    "vendors": {
        "id": "INT",
        "vendor_code": "VARCHAR(32)",
        "vendor_name": "VARCHAR(128)",
        "contact_email": "VARCHAR(128)",
        "country": "VARCHAR(64)",
        "payment_terms": "VARCHAR(32)",
        "rating": "DECIMAL(3,2)",
        "created_at": "TIMESTAMP",
    },
    "inventory_items": {
        "id": "INT",
        "sku": "VARCHAR(32)",
        "item_name": "VARCHAR(128)",
        "category": "VARCHAR(64)",
        "quantity_on_hand": "INT",
        "reorder_level": "INT",
        "unit_cost": "DECIMAL(12,2)",
        "unit_price": "DECIMAL(12,2)",
        "warehouse_location": "VARCHAR(64)",
        "updated_at": "TIMESTAMP",
    },
    "sales_orders": {
        "id": "INT",
        "order_number": "VARCHAR(32)",
        "customer_name": "VARCHAR(128)",
        "sku": "VARCHAR(32)",
        "quantity": "INT",
        "unit_price": "DECIMAL(12,2)",
        "total_amount": "DECIMAL(14,2)",
        "status": "VARCHAR(32)",
        "order_date": "DATE",
    },
    "purchase_orders": {
        "id": "INT",
        "po_number": "VARCHAR(32)",
        "vendor_id": "INT",
        "sku": "VARCHAR(32)",
        "quantity": "INT",
        "unit_cost": "DECIMAL(12,2)",
        "total_cost": "DECIMAL(14,2)",
        "status": "VARCHAR(32)",
        "expected_date": "DATE",
        "created_at": "TIMESTAMP",
    },
}


@dataclass(frozen=True)
class RolePolicy:
    """Immutable RBAC policy definition for an ERP user role."""

    role: RoleType
    allowed_tables: frozenset[str]
    allowed_columns: dict[str, tuple[str, ...]]
    restricted_columns: tuple[str, ...]
    allowed_tools: frozenset[str]
    write_permissions: dict[str, frozenset[str]] = field(default_factory=dict)


ROLE_POLICIES: dict[RoleType, RolePolicy] = {
    "ADMIN": RolePolicy(
        role="ADMIN",
        allowed_tables=frozenset({"sales_orders", "purchase_orders", "vendors", "inventory_items"}),
        allowed_columns={tbl: tuple(cols.keys()) for tbl, cols in TABLE_SCHEMAS.items()},
        restricted_columns=(),
        allowed_tools=frozenset(
            {
                "get_sales_summary",
                "list_sales_orders",
                "list_inventory_items",
                "list_low_stock_inventory",
                "get_vendor_spend",
                "list_purchase_orders",
                "list_vendors",
            }
        ),
        write_permissions={
            "sales_orders": frozenset({"INSERT", "UPDATE", "DELETE"}),
            "purchase_orders": frozenset({"INSERT", "UPDATE", "DELETE"}),
            "vendors": frozenset({"INSERT", "UPDATE", "DELETE"}),
            "inventory_items": frozenset({"INSERT", "UPDATE", "DELETE"}),
        },
    ),
    "SALES": RolePolicy(
        role="SALES",
        allowed_tables=frozenset({"sales_orders", "inventory_items"}),
        allowed_columns={
            "sales_orders": tuple(TABLE_SCHEMAS["sales_orders"].keys()),
            "inventory_items": (
                "id",
                "sku",
                "item_name",
                "category",
                "quantity_on_hand",
                "reorder_level",
                "unit_price",
                "warehouse_location",
                "updated_at",
            ),
        },
        restricted_columns=("purchase_orders.*", "vendors.*", "inventory_items.unit_cost"),
        allowed_tools=frozenset(
            {
                "get_sales_summary",
                "list_sales_orders",
                "list_inventory_items",
                "list_low_stock_inventory",
            }
        ),
        write_permissions={
            "sales_orders": frozenset({"INSERT", "UPDATE"}),
        },
    ),
    "PURCHASE": RolePolicy(
        role="PURCHASE",
        allowed_tables=frozenset({"purchase_orders", "vendors", "inventory_items"}),
        allowed_columns={
            "purchase_orders": tuple(TABLE_SCHEMAS["purchase_orders"].keys()),
            "vendors": tuple(TABLE_SCHEMAS["vendors"].keys()),
            "inventory_items": (
                "id",
                "sku",
                "item_name",
                "category",
                "quantity_on_hand",
                "reorder_level",
                "unit_cost",
                "warehouse_location",
                "updated_at",
            ),
        },
        restricted_columns=("sales_orders.*", "inventory_items.unit_price"),
        allowed_tools=frozenset(
            {
                "list_inventory_items",
                "list_low_stock_inventory",
                "get_vendor_spend",
                "list_purchase_orders",
                "list_vendors",
            }
        ),
        write_permissions={
            "purchase_orders": frozenset({"INSERT", "UPDATE"}),
            "vendors": frozenset({"INSERT", "UPDATE"}),
        },
    ),
    "VIEWER": RolePolicy(
        role="VIEWER",
        allowed_tables=frozenset({"inventory_items"}),
        allowed_columns={
            "inventory_items": (
                "id",
                "sku",
                "item_name",
                "category",
                "quantity_on_hand",
                "reorder_level",
                "warehouse_location",
                "updated_at",
            ),
        },
        restricted_columns=(
            "sales_orders.*",
            "purchase_orders.*",
            "vendors.*",
            "inventory_items.unit_cost",
            "inventory_items.unit_price",
        ),
        allowed_tools=frozenset({"list_inventory_items", "list_low_stock_inventory"}),
        write_permissions={},
    ),
}


class RbacAuthorizationError(PermissionError):
    """Raised when a role attempts to access a forbidden domain, table, column, or tool."""


_DOMAIN_INTENT_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "sales_orders",
        re.compile(
            r"\b(sales(?:[\s_]+orders?|\s+summary)?|customer\s+(?:orders?|revenue)|revenue)\b",
            re.I,
        ),
        "sales_orders",
    ),
    (
        "purchase_orders",
        re.compile(
            r"\b(purchase[\s_]+orders?|pos?|procurement(?:\s+orders?|\s+spend)?|purchasing|vendor\s+spend)\b",
            re.I,
        ),
        "purchase_orders",
    ),
    (
        "vendors",
        re.compile(r"\b(vendors?|suppliers?)\b", re.I),
        "vendors",
    ),
)


class RbacPolicyEngine:
    """Provides schema pruning, tool filtering, and authorization verification."""

    @staticmethod
    def get_policy(role: RoleType) -> RolePolicy:
        if role not in ROLE_POLICIES:
            raise RbacAuthorizationError(f"Unsupported role '{role}'.")
        return ROLE_POLICIES[role]

    @classmethod
    def get_allowed_schema_ddl(cls, role: RoleType) -> str:
        """Return pruned MySQL DDL containing ONLY tables and columns allowed for `role`."""
        policy = cls.get_policy(role)
        blocks: list[str] = []
        for table in sorted(policy.allowed_tables):
            cols = policy.allowed_columns[table]
            col_defs = ",\n  ".join(f"{col} {TABLE_SCHEMAS[table][col]}" for col in cols)
            blocks.append(f"CREATE TABLE {table} (\n  {col_defs}\n);")
        return "\n\n".join(blocks)

    @classmethod
    def validate_tool_access(cls, role: RoleType, tool_name: str) -> None:
        """Raise RbacAuthorizationError if `tool_name` is outside `role`'s allowlist."""
        policy = cls.get_policy(role)
        if tool_name not in policy.allowed_tools:
            raise RbacAuthorizationError(
                f"Role '{role}' is not authorized to invoke tool '{tool_name}'."
            )

    @classmethod
    def check_question_domain_access(cls, role: RoleType, question: str) -> None:
        """Fail fast on explicit natural-language requests for restricted domains or columns."""
        policy = cls.get_policy(role)
        for required_table, pattern, label in _DOMAIN_INTENT_RULES:
            if required_table not in policy.allowed_tables and pattern.search(question):
                raise RbacAuthorizationError(
                    f"Access denied for role '{role}': domain '{label}' is outside your permissions."
                )

        if "unit_cost" not in policy.allowed_columns.get("inventory_items", ()) and re.search(
            r"\b(unit[_\s]?cost|cost\s+price|margin|procurement\s+cost)\b", question, re.I
        ):
            raise RbacAuthorizationError(
                f"Access denied for role '{role}': column 'unit_cost' is restricted."
            )

        if "unit_price" not in policy.allowed_columns.get("inventory_items", ()) and re.search(
            r"\b(unit[_\s]?price|selling\s+price|sale\s+price)\b", question, re.I
        ):
            raise RbacAuthorizationError(
                f"Access denied for role '{role}': column 'unit_price' is restricted."
            )

    @classmethod
    def validate_write_access(
        cls,
        role: RoleType,
        table: str,
        operation: str,
        columns: set[str] | None = None,
    ) -> None:
        """Raise RbacAuthorizationError if `role` cannot perform `operation` on `table`/`columns`."""
        policy = cls.get_policy(role)
        op_upper = operation.upper()
        allowed_ops = policy.write_permissions.get(table, frozenset())
        if op_upper not in allowed_ops:
            raise RbacAuthorizationError(
                f"Role '{role}' is not authorized to perform {op_upper} on table '{table}'."
            )
        if columns:
            allowed_cols = set(policy.allowed_columns.get(table, ()))
            disallowed = sorted(col for col in columns if col not in allowed_cols)
            if disallowed:
                raise RbacAuthorizationError(
                    f"Role '{role}' is not authorized to write column(s) {disallowed} on '{table}'."
                )
