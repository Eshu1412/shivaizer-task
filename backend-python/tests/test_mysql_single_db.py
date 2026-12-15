"""Unit tests for single-database MySQL URL normalization and AST tenant prefixing."""
from __future__ import annotations

import pytest

from app.config import Settings
from app.copilot.sql_validator import SqlValidationError, validate_and_compile_sql
from app.db.tenant_router import rewrite_sql_for_prefixed_tenant
from app.rbac.policy import RbacAuthorizationError


def test_mysql_url_normalization_and_single_db_detection() -> None:
    cfg = Settings(
        _env_file=None,
        db_mode="mysql",
        mysql_url="mysql://demo_user:p%40ss@db.example.com:3306/app_db",
    )
    assert cfg.is_mysql_single_db() is True
    assert (
        cfg.effective_mysql_single_db_url()
        == "mysql+pymysql://demo_user:p%40ss@db.example.com:3306/app_db?charset=utf8mb4"
    )

    fallback_cfg = Settings(
        _env_file=None,
        db_mode="mysql",
        mysql_url="",
        mysql_single_db=True,
        mysql_host="db.example.com",
        mysql_port=3307,
        mysql_user="custom_user",
        mysql_password="secret",
        mysql_control_db="single_schema",
    )
    assert fallback_cfg.is_mysql_single_db() is True
    assert (
        fallback_cfg.effective_mysql_single_db_url()
        == "mysql+pymysql://custom_user:secret@db.example.com:3307/single_schema?charset=utf8mb4"
    )


def test_rewrite_sql_for_prefixed_tenant_isolates_tables_and_preserves_ctes() -> None:
    alpha_sql = rewrite_sql_for_prefixed_tenant(
        "SELECT po.po_number, v.vendor_name FROM purchase_orders po "
        "JOIN vendors v ON v.id = po.vendor_id WHERE po.status = :status LIMIT :limit",
        "tenant_alpha",
    )
    assert "alpha_purchase_orders AS po" in alpha_sql
    assert "alpha_vendors AS v" in alpha_sql
    assert ":status" in alpha_sql
    assert ":limit" in alpha_sql

    beta_qualified = rewrite_sql_for_prefixed_tenant(
        "SELECT inventory_items.sku FROM inventory_items LIMIT 10",
        "tenant_beta",
    )
    assert "beta_inventory_items AS inventory_items" in beta_qualified

    cte_sql = rewrite_sql_for_prefixed_tenant(
        "WITH low AS (SELECT sku FROM inventory_items WHERE quantity_on_hand <= reorder_level) "
        "SELECT sku FROM low LIMIT 10",
        "tenant_alpha",
    )
    assert "alpha_inventory_items" in cte_sql
    assert "alpha_low" not in cte_sql


def test_ast_validator_still_blocks_direct_prefixed_table_access() -> None:
    with pytest.raises((SqlValidationError, RbacAuthorizationError)):
        validate_and_compile_sql("SELECT sku FROM beta_inventory_items LIMIT 5", "ADMIN")
    with pytest.raises((SqlValidationError, RbacAuthorizationError)):
        validate_and_compile_sql("SELECT sku FROM alpha_inventory_items LIMIT 5", "ADMIN")


def test_rewrite_sql_handles_write_table_qualifiers_and_blocks_control_tables() -> None:
    rewritten = rewrite_sql_for_prefixed_tenant(
        "UPDATE vendors SET rating = 4.5 WHERE vendors.id = 1",
        "tenant_alpha",
    )
    assert "UPDATE alpha_vendors " in rewritten
    assert "alpha_vendors.id" in rewritten

    with pytest.raises(ValueError):
        rewrite_sql_for_prefixed_tenant("SELECT username FROM users", "tenant_alpha")
    with pytest.raises(ValueError):
        rewrite_sql_for_prefixed_tenant("SHOW TABLES", "tenant_alpha")
