"""Parameterized ERP Copilot tools dynamically filtered and projected by RBAC role."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.copilot.field_validation import STATUS_ALLOWLIST
from app.models import RoleType
from app.rbac.policy import RbacPolicyEngine


@dataclass(frozen=True)
class BuiltToolQuery:
    """Compiled tool query ready for SQL AST validation and read-only execution."""

    tool_name: str
    mysql_sql: str
    params: dict[str, Any]
    summary_prefix: str


_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "get_sales_summary",
        "description": "Summarize sales order counts, total units, and revenue grouped by order status.",
        "parameters": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": list(STATUS_ALLOWLIST["sales_orders"]),
                    "description": "Optional sales order status filter.",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_sales_orders",
        "description": (
            "List recent sales orders with customer names, SKUs, quantities, "
            "pricing, and statuses."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": list(STATUS_ALLOWLIST["sales_orders"]),
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_inventory_items",
        "description": (
            "List inventory items and stock quantities filtered by optional category, "
            "strictly respecting role column permissions."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "category": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_low_stock_inventory",
        "description": "Find inventory items whose quantity_on_hand is at or below reorder_level.",
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_vendor_spend",
        "description": "Aggregate purchase order count and total spend per vendor.",
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_purchase_orders",
        "description": (
            "List purchase orders joined with vendor names, SKU, cost, status, "
            "and expected delivery date."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": list(STATUS_ALLOWLIST["purchase_orders"]),
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_vendors",
        "description": "List approved ERP vendors ordered by rating.",
        "parameters": {
            "type": "object",
            "properties": {
                "country": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
            },
            "additionalProperties": False,
        },
    },
]


def get_openai_tools_for_role(role: RoleType, include_sql_tool: bool = True) -> list[dict[str, Any]]:
    """Return OpenAI tool schemas filtered strictly to tools permitted for `role`."""
    policy = RbacPolicyEngine.get_policy(role)
    tools: list[dict[str, Any]] = [
        {
            "type": "function",
            "function": {
                "name": item["name"],
                "description": item["description"],
                "parameters": item["parameters"],
            },
        }
        for item in _TOOL_DEFINITIONS
        if item["name"] in policy.allowed_tools
    ]
    if include_sql_tool:
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": "run_readonly_sql",
                    "description": (
                        "Execute a read-only MySQL SELECT query for ad-hoc analytical questions "
                        "using ONLY the tables and columns present in your permitted schema."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "sql": {
                                "type": "string",
                                "description": (
                                    "Single MySQL SELECT statement with explicit columns "
                                    "and LIMIT <= 100."
                                ),
                            },
                            "summary": {
                                "type": "string",
                                "description": "Concise 1-sentence explanation of the query result.",
                            },
                        },
                        "required": ["sql", "summary"],
                        "additionalProperties": False,
                    },
                },
            }
        )
    return tools


def _clamp_limit(raw_limit: Any, default: int = 25) -> int:
    if isinstance(raw_limit, bool):
        return default
    try:
        val = int(raw_limit)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(1, min(val, 100))


def _clean_str_arg(raw_val: Any) -> str | None:
    if not isinstance(raw_val, str):
        return None
    stripped = raw_val.strip()
    return stripped or None


def _clean_status_arg(raw_val: Any, table: str) -> str | None:
    cleaned = _clean_str_arg(raw_val)
    if cleaned is None:
        return None
    upper = cleaned.upper()
    if upper not in STATUS_ALLOWLIST[table]:
        raise ValueError(f"Invalid status '{cleaned}' for {table}.")
    return upper


def build_tool_query(role: RoleType, tool_name: str, args: dict[str, Any]) -> BuiltToolQuery:
    """Validate RBAC permission for `tool_name` and construct a safe parameterized SQL query."""
    RbacPolicyEngine.validate_tool_access(role, tool_name)
    policy = RbacPolicyEngine.get_policy(role)

    if tool_name == "get_sales_summary":
        status = _clean_status_arg(args.get("status"), "sales_orders")
        params: dict[str, Any] = {}
        where_clause = " WHERE status = :status" if status else ""
        if status:
            params["status"] = status
        sql = (
            "SELECT status, COUNT(*) AS order_count, "
            "SUM(quantity) AS total_units, ROUND(SUM(total_amount), 2) AS total_revenue "
            f"FROM sales_orders{where_clause} "
            "GROUP BY status ORDER BY total_revenue DESC LIMIT 20"
        )
        return BuiltToolQuery(tool_name, sql, params, "Sales summary by status")

    if tool_name == "list_sales_orders":
        status = _clean_status_arg(args.get("status"), "sales_orders")
        limit = _clamp_limit(args.get("limit"))
        params = {"limit": limit}
        where_clause = " WHERE status = :status" if status else ""
        if status:
            params["status"] = status
        sql = (
            "SELECT order_number, customer_name, sku, quantity, unit_price, total_amount, status, order_date "
            f"FROM sales_orders{where_clause} "
            "ORDER BY order_date DESC, id DESC LIMIT :limit"
        )
        return BuiltToolQuery(tool_name, sql, params, "Sales orders")

    if tool_name in ("list_inventory_items", "list_low_stock_inventory"):
        allowed_cols = [
            col for col in policy.allowed_columns["inventory_items"] if col not in ("id", "updated_at")
        ]
        col_list = ", ".join(allowed_cols)
        limit = _clamp_limit(args.get("limit"))
        params = {"limit": limit}
        if tool_name == "list_low_stock_inventory":
            sql = (
                f"SELECT {col_list} FROM inventory_items "
                "WHERE quantity_on_hand <= reorder_level "
                "ORDER BY (reorder_level - quantity_on_hand) DESC, sku ASC LIMIT :limit"
            )
            return BuiltToolQuery(tool_name, sql, params, "Low-stock inventory items")

        category = _clean_str_arg(args.get("category"))
        where_clause = " WHERE LOWER(category) = LOWER(:category)" if category else ""
        if category:
            params["category"] = category
        sql = (
            f"SELECT {col_list} FROM inventory_items{where_clause} "
            "ORDER BY sku ASC LIMIT :limit"
        )
        return BuiltToolQuery(tool_name, sql, params, "Inventory stock items")

    if tool_name == "get_vendor_spend":
        limit = _clamp_limit(args.get("limit"))
        sql = (
            "SELECT v.vendor_code, v.vendor_name, v.country, v.rating, "
            "COUNT(po.id) AS po_count, ROUND(COALESCE(SUM(po.total_cost), 0), 2) AS total_spend "
            "FROM vendors v LEFT JOIN purchase_orders po ON po.vendor_id = v.id "
            "GROUP BY v.id, v.vendor_code, v.vendor_name, v.country, v.rating "
            "ORDER BY total_spend DESC LIMIT :limit"
        )
        return BuiltToolQuery(tool_name, sql, {"limit": limit}, "Vendor procurement spend")

    if tool_name == "list_purchase_orders":
        status = _clean_status_arg(args.get("status"), "purchase_orders")
        limit = _clamp_limit(args.get("limit"))
        params = {"limit": limit}
        where_clause = " WHERE po.status = :status" if status else ""
        if status:
            params["status"] = status
        sql = (
            "SELECT po.po_number, v.vendor_name, po.sku, po.quantity, po.unit_cost, "
            "po.total_cost, po.status, po.expected_date "
            "FROM purchase_orders po JOIN vendors v ON po.vendor_id = v.id"
            f"{where_clause} ORDER BY po.expected_date DESC, po.id DESC LIMIT :limit"
        )
        return BuiltToolQuery(tool_name, sql, params, "Purchase orders")

    if tool_name == "list_vendors":
        country = _clean_str_arg(args.get("country"))
        limit = _clamp_limit(args.get("limit"))
        params = {"limit": limit}
        where_clause = " WHERE LOWER(country) = LOWER(:country)" if country else ""
        if country:
            params["country"] = country
        sql = (
            "SELECT vendor_code, vendor_name, contact_email, country, payment_terms, rating "
            f"FROM vendors{where_clause} ORDER BY rating DESC, vendor_name ASC LIMIT :limit"
        )
        return BuiltToolQuery(tool_name, sql, params, "Vendors")

    raise ValueError(f"Unhandled tool '{tool_name}'")
