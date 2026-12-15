"""Single-database MySQL bootstrapper creating control and prefixed tenant tables."""
from __future__ import annotations

from datetime import date
from typing import Any

from sqlalchemy import Engine, text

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

_CONTROL_TABLES: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS tenants (
        tenant_id VARCHAR(64) PRIMARY KEY,
        tenant_name VARCHAR(128) NOT NULL,
        schema_name VARCHAR(64) NOT NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(64) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        full_name VARCHAR(128) NOT NULL,
        tenant_id VARCHAR(64) NOT NULL,
        role ENUM('ADMIN', 'SALES', 'PURCHASE', 'VIEWER') NOT NULL,
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT fk_users_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_logs (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        username VARCHAR(64) NOT NULL,
        tenant_id VARCHAR(64) NOT NULL,
        role VARCHAR(32) NOT NULL,
        question TEXT NOT NULL,
        decision ENUM('ALLOWED', 'DENIED') NOT NULL,
        denial_reason VARCHAR(512) NULL,
        planner_mode VARCHAR(32) NOT NULL,
        tool_name VARCHAR(128) NULL,
        executed_sql TEXT NULL,
        row_count INT NOT NULL DEFAULT 0,
        latency_ms INT NOT NULL DEFAULT 0,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_audit_tenant_created (tenant_id, created_at),
        INDEX idx_audit_user (username)
    )
    """,
)


def _tenant_ddl(prefix: str) -> tuple[str, ...]:
    return (
        f"""
        CREATE TABLE IF NOT EXISTS {prefix}vendors (
            id INT AUTO_INCREMENT PRIMARY KEY,
            vendor_code VARCHAR(32) NOT NULL UNIQUE,
            vendor_name VARCHAR(128) NOT NULL,
            contact_email VARCHAR(128) NOT NULL,
            country VARCHAR(64) NOT NULL,
            payment_terms VARCHAR(32) NOT NULL,
            rating DECIMAL(3, 2) NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS {prefix}inventory_items (
            id INT AUTO_INCREMENT PRIMARY KEY,
            sku VARCHAR(32) NOT NULL UNIQUE,
            item_name VARCHAR(128) NOT NULL,
            category VARCHAR(64) NOT NULL,
            quantity_on_hand INT NOT NULL,
            reorder_level INT NOT NULL,
            unit_cost DECIMAL(12, 2) NOT NULL,
            unit_price DECIMAL(12, 2) NOT NULL,
            warehouse_location VARCHAR(64) NOT NULL,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS {prefix}sales_orders (
            id INT AUTO_INCREMENT PRIMARY KEY,
            order_number VARCHAR(32) NOT NULL UNIQUE,
            customer_name VARCHAR(128) NOT NULL,
            sku VARCHAR(32) NOT NULL,
            quantity INT NOT NULL,
            unit_price DECIMAL(12, 2) NOT NULL,
            total_amount DECIMAL(14, 2) NOT NULL,
            status ENUM('PENDING', 'CONFIRMED', 'SHIPPED', 'DELIVERED', 'CANCELLED') NOT NULL,
            order_date DATE NOT NULL,
            INDEX idx_{prefix}sales_sku (sku),
            INDEX idx_{prefix}sales_date (order_date)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS {prefix}purchase_orders (
            id INT AUTO_INCREMENT PRIMARY KEY,
            po_number VARCHAR(32) NOT NULL UNIQUE,
            vendor_id INT NOT NULL,
            sku VARCHAR(32) NOT NULL,
            quantity INT NOT NULL,
            unit_cost DECIMAL(12, 2) NOT NULL,
            total_cost DECIMAL(14, 2) NOT NULL,
            status ENUM('DRAFT', 'APPROVED', 'ORDERED', 'RECEIVED', 'CANCELLED') NOT NULL,
            expected_date DATE NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT fk_{prefix}po_vendor FOREIGN KEY (vendor_id) REFERENCES {prefix}vendors(id),
            INDEX idx_{prefix}po_sku (sku),
            INDEX idx_{prefix}po_vendor (vendor_id)
        )
        """,
    )


def _rows_to_params(rows: list[tuple[Any, ...]]) -> list[dict[str, Any]]:
    if not rows:
        return []
    width = len(rows[0])
    keys = tuple(f"c{i}" for i in range(width))
    return [dict(zip(keys, row, strict=True)) for row in rows]


def _seed_tenant_tables(
    engine: Engine,
    prefix: str,
    tenant_key: str,
    vendors: list[tuple[Any, ...]],
    inventory: list[tuple[Any, ...]],
    sales: list[tuple[Any, ...]],
    purchases: list[tuple[Any, ...]],
) -> None:
    with engine.begin() as conn:
        for ddl in _tenant_ddl(prefix):
            conn.execute(text(ddl))
        if conn.execute(text(f"SELECT 1 FROM {prefix}vendors LIMIT 1")).first() is not None:
            today_iso = date.today().isoformat()
            has_today_sales = (
                conn.execute(
                    text(f"SELECT 1 FROM {prefix}sales_orders WHERE order_date = :today LIMIT 1"),
                    {"today": today_iso},
                ).first()
                is not None
            )
            has_today_po = (
                conn.execute(
                    text(f"SELECT 1 FROM {prefix}purchase_orders WHERE expected_date = :today LIMIT 1"),
                    {"today": today_iso},
                ).first()
                is not None
            )
            if has_today_sales and has_today_po:
                return
            recent_sales = [row[1:] for row in build_recent_sales_rows(tenant_key)]  # type: ignore[arg-type]
            recent_po = [row[1:] for row in build_recent_purchase_rows(tenant_key)]  # type: ignore[arg-type]
            if not has_today_sales:
                conn.execute(
                    text(
                        f"""
                        INSERT INTO {prefix}sales_orders
                        (order_number, customer_name, sku, quantity, unit_price, total_amount, status, order_date)
                        VALUES (:c0, :c1, :c2, :c3, :c4, :c5, :c6, :c7)
                        ON DUPLICATE KEY UPDATE order_number = order_number
                        """
                    ),
                    _rows_to_params(recent_sales),
                )
            if not has_today_po:
                conn.execute(
                    text(
                        f"""
                        INSERT INTO {prefix}purchase_orders
                        (po_number, vendor_id, sku, quantity, unit_cost, total_cost, status, expected_date)
                        VALUES (:c0, :c1, :c2, :c3, :c4, :c5, :c6, :c7)
                        ON DUPLICATE KEY UPDATE po_number = po_number
                        """
                    ),
                    _rows_to_params(recent_po),
                )
            return
        conn.execute(
            text(
                f"""
                INSERT INTO {prefix}vendors
                (id, vendor_code, vendor_name, contact_email, country, payment_terms, rating)
                VALUES (:c0, :c1, :c2, :c3, :c4, :c5, :c6)
                ON DUPLICATE KEY UPDATE id = id
                """
            ),
            _rows_to_params(vendors),
        )
        conn.execute(
            text(
                f"""
                INSERT INTO {prefix}inventory_items
                (id, sku, item_name, category, quantity_on_hand, reorder_level, unit_cost, unit_price, warehouse_location)
                VALUES (:c0, :c1, :c2, :c3, :c4, :c5, :c6, :c7, :c8)
                ON DUPLICATE KEY UPDATE id = id
                """
            ),
            _rows_to_params(inventory),
        )
        conn.execute(
            text(
                f"""
                INSERT INTO {prefix}sales_orders
                (id, order_number, customer_name, sku, quantity, unit_price, total_amount, status, order_date)
                VALUES (:c0, :c1, :c2, :c3, :c4, :c5, :c6, :c7, :c8)
                ON DUPLICATE KEY UPDATE id = id
                """
            ),
            _rows_to_params(sales),
        )
        conn.execute(
            text(
                f"""
                INSERT INTO {prefix}purchase_orders
                (id, po_number, vendor_id, sku, quantity, unit_cost, total_cost, status, expected_date)
                VALUES (:c0, :c1, :c2, :c3, :c4, :c5, :c6, :c7, :c8)
                ON DUPLICATE KEY UPDATE id = id
                """
            ),
            _rows_to_params(purchases),
        )


def ensure_mysql_single_database(engine: Engine) -> None:
    """Create and idempotently seed control + prefixed tenant tables in one MySQL database."""
    with engine.begin() as conn:
        for ddl in _CONTROL_TABLES:
            conn.execute(text(ddl))
        if conn.execute(text("SELECT 1 FROM tenants LIMIT 1")).first() is None:
            conn.execute(
                text(
                    "INSERT INTO tenants (tenant_id, tenant_name, schema_name) "
                    "VALUES (:c0, :c1, :c2) ON DUPLICATE KEY UPDATE tenant_id = tenant_id"
                ),
                _rows_to_params(TENANT_SEED_ROWS),
            )
            conn.execute(
                text(
                    "INSERT INTO users (username, password_hash, full_name, tenant_id, role, is_active) "
                    "VALUES (:c0, :c1, :c2, :c3, :c4, :c5) ON DUPLICATE KEY UPDATE username = username"
                ),
                _rows_to_params(USER_SEED_ROWS),
            )

    _seed_tenant_tables(
        engine, "alpha_", "tenant_alpha", ALPHA_VENDORS, ALPHA_INVENTORY, ALPHA_SALES, ALPHA_PURCHASES
    )
    _seed_tenant_tables(
        engine, "beta_", "tenant_beta", BETA_VENDORS, BETA_INVENTORY, BETA_SALES, BETA_PURCHASES
    )
