"""Isolated local SQLite bootstrapper mirroring the MySQL schema and seed dataset."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import date
from pathlib import Path
from typing import Any

from app.db.seed_data import (
    ALPHA_INVENTORY,
    ALPHA_PURCHASES,
    ALPHA_SALES,
    ALPHA_VENDORS,
    BETA_INVENTORY,
    BETA_PURCHASES,
    BETA_SALES,
    BETA_VENDORS,
    TENANT_SEED_ROWS,
    USER_SEED_ROWS,
    build_recent_purchase_rows,
    build_recent_sales_rows,
)

_CONTROL_DDL = """
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id TEXT PRIMARY KEY,
    tenant_name TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ADMIN', 'SALES', 'PURCHASE', 'VIEWER')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    role TEXT NOT NULL,
    question TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('ALLOWED', 'DENIED')),
    denial_reason TEXT,
    planner_mode TEXT NOT NULL,
    tool_name TEXT,
    executed_sql TEXT,
    row_count INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_logs (tenant_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs (username);
"""

_TENANT_DDL = """
CREATE TABLE IF NOT EXISTS vendors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_code TEXT NOT NULL UNIQUE,
    vendor_name TEXT NOT NULL,
    contact_email TEXT NOT NULL,
    country TEXT NOT NULL,
    payment_terms TEXT NOT NULL,
    rating REAL NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS inventory_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT NOT NULL UNIQUE,
    item_name TEXT NOT NULL,
    category TEXT NOT NULL,
    quantity_on_hand INTEGER NOT NULL,
    reorder_level INTEGER NOT NULL,
    unit_cost REAL NOT NULL,
    unit_price REAL NOT NULL,
    warehouse_location TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sales_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_number TEXT NOT NULL UNIQUE,
    customer_name TEXT NOT NULL,
    sku TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    unit_price REAL NOT NULL,
    total_amount REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('PENDING', 'CONFIRMED', 'SHIPPED', 'DELIVERED', 'CANCELLED')),
    order_date TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sales_sku ON sales_orders (sku);
CREATE INDEX IF NOT EXISTS idx_sales_date ON sales_orders (order_date);

CREATE TABLE IF NOT EXISTS purchase_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    po_number TEXT NOT NULL UNIQUE,
    vendor_id INTEGER NOT NULL,
    sku TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    unit_cost REAL NOT NULL,
    total_cost REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('DRAFT', 'APPROVED', 'ORDERED', 'RECEIVED', 'CANCELLED')),
    expected_date TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (vendor_id) REFERENCES vendors(id)
);

CREATE INDEX IF NOT EXISTS idx_po_sku ON purchase_orders (sku);
CREATE INDEX IF NOT EXISTS idx_po_vendor ON purchase_orders (vendor_id);
"""


def _seed_control(path: Path) -> None:
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(_CONTROL_DDL)
        conn.execute("PRAGMA foreign_keys = ON")
        if conn.execute("SELECT 1 FROM tenants LIMIT 1").fetchone() is not None:
            return
        with conn:
            conn.executemany(
                "INSERT INTO tenants (tenant_id, tenant_name, schema_name) VALUES (?, ?, ?)",
                TENANT_SEED_ROWS,
            )
            conn.executemany(
                """
                INSERT INTO users (username, password_hash, full_name, tenant_id, role, is_active)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                USER_SEED_ROWS,
            )


def _seed_tenant(
    path: Path,
    tenant_key: str,
    vendors: list[tuple[Any, ...]],
    inventory: list[tuple[Any, ...]],
    sales: list[tuple[Any, ...]],
    purchases: list[tuple[Any, ...]],
) -> None:
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(_TENANT_DDL)
        conn.execute("PRAGMA foreign_keys = ON")
        if conn.execute("SELECT 1 FROM vendors LIMIT 1").fetchone() is not None:
            today_iso = date.today().isoformat()
            has_today_sales = (
                conn.execute(
                    "SELECT 1 FROM sales_orders WHERE order_date = ? LIMIT 1", (today_iso,)
                ).fetchone()
                is not None
            )
            has_today_po = (
                conn.execute(
                    "SELECT 1 FROM purchase_orders WHERE expected_date = ? LIMIT 1", (today_iso,)
                ).fetchone()
                is not None
            )
            if has_today_sales and has_today_po:
                return
            recent_sales = [row[1:] for row in build_recent_sales_rows(tenant_key)]  # type: ignore[arg-type]
            recent_po = [row[1:] for row in build_recent_purchase_rows(tenant_key)]  # type: ignore[arg-type]
            with conn:
                if not has_today_sales:
                    conn.executemany(
                        """
                        INSERT OR IGNORE INTO sales_orders
                        (order_number, customer_name, sku, quantity, unit_price, total_amount, status, order_date)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        recent_sales,
                    )
                if not has_today_po:
                    conn.executemany(
                        """
                        INSERT OR IGNORE INTO purchase_orders
                        (po_number, vendor_id, sku, quantity, unit_cost, total_cost, status, expected_date)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        recent_po,
                    )
            return
        with conn:
            conn.executemany(
                """
                INSERT INTO vendors
                (id, vendor_code, vendor_name, contact_email, country, payment_terms, rating)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                vendors,
            )
            conn.executemany(
                """
                INSERT INTO inventory_items
                (id, sku, item_name, category, quantity_on_hand, reorder_level, unit_cost, unit_price, warehouse_location)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                inventory,
            )
            conn.executemany(
                """
                INSERT INTO sales_orders
                (id, order_number, customer_name, sku, quantity, unit_price, total_amount, status, order_date)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                sales,
            )
            conn.executemany(
                """
                INSERT INTO purchase_orders
                (id, po_number, vendor_id, sku, quantity, unit_cost, total_cost, status, expected_date)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                purchases,
            )


def ensure_sqlite_databases(control_path: Path, alpha_path: Path, beta_path: Path) -> None:
    """Create and idempotently seed the 3 isolated SQLite database files."""
    _seed_control(control_path)
    _seed_tenant(alpha_path, "tenant_alpha", ALPHA_VENDORS, ALPHA_INVENTORY, ALPHA_SALES, ALPHA_PURCHASES)
    _seed_tenant(beta_path, "tenant_beta", BETA_VENDORS, BETA_INVENTORY, BETA_SALES, BETA_PURCHASES)
