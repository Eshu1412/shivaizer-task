"""Tests for role-based write SQL authorization (INSERT/UPDATE/DELETE)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.copilot.sql_validator import SqlValidationError, validate_and_compile_write_sql
from app.rbac.policy import RbacAuthorizationError, RbacPolicyEngine
from tests.conftest import login_and_get_headers


def test_admin_can_insert_update_delete_all_erp_tables() -> None:
    for table, insert_sql in [
        (
            "sales_orders",
            "INSERT INTO sales_orders "
            "(order_number, customer_name, sku, quantity, unit_price, total_amount, status, order_date) "
            "VALUES ('SO-9001', 'Acme', 'SKU-1', 2, 10.00, 20.00, 'PENDING', '2026-01-01')",
        ),
        (
            "purchase_orders",
            "INSERT INTO purchase_orders "
            "(po_number, vendor_id, sku, quantity, unit_cost, total_cost, status, expected_date) "
            "VALUES ('PO-9001', 1, 'SKU-1', 5, 8.00, 40.00, 'ORDERED', '2026-01-10')",
        ),
        (
            "vendors",
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-900', 'Test Vendor', 'v@example.com', 'US', 'NET30', 4.5)",
        ),
        (
            "inventory_items",
            "INSERT INTO inventory_items "
            "(sku, item_name, category, quantity_on_hand, reorder_level, "
            "unit_cost, unit_price, warehouse_location) "
            "VALUES ('SKU-900', 'Widget', 'Hardware', 10, 2, 5.00, 12.00, 'A1')",
        ),
    ]:
        plan = validate_and_compile_write_sql(insert_sql, "ADMIN")
        assert plan.operation == "INSERT"
        assert plan.target_table == table

    upd = validate_and_compile_write_sql(
        "UPDATE inventory_items SET quantity_on_hand = 25 WHERE sku = 'SKU-900'", "ADMIN"
    )
    assert upd.operation == "UPDATE"
    assert upd.target_table == "inventory_items"

    dele = validate_and_compile_write_sql(
        "DELETE FROM sales_orders WHERE order_number = 'SO-9001'", "ADMIN"
    )
    assert dele.operation == "DELETE"
    assert dele.target_table == "sales_orders"


def test_sales_write_permissions() -> None:
    plan = validate_and_compile_write_sql(
        "INSERT INTO sales_orders "
        "(order_number, customer_name, sku, quantity, unit_price, total_amount, status, order_date) "
        "VALUES ('SO-9002', 'Beta', 'SKU-2', 1, 15.00, 15.00, 'CONFIRMED', '2026-01-02')",
        "SALES",
    )
    assert plan.operation == "INSERT"
    assert plan.target_table == "sales_orders"

    upd = validate_and_compile_write_sql(
        "UPDATE sales_orders SET status = 'SHIPPED' WHERE order_number = 'SO-9002'",
        "SALES",
    )
    assert upd.operation == "UPDATE"

    with pytest.raises(RbacAuthorizationError):
        validate_and_compile_write_sql(
            "DELETE FROM sales_orders WHERE order_number = 'SO-9002'", "SALES"
        )

    with pytest.raises(RbacAuthorizationError):
        validate_and_compile_write_sql(
            "UPDATE vendors SET rating = 5.0 WHERE vendor_code = 'V-1'", "SALES"
        )

    with pytest.raises(RbacAuthorizationError):
        validate_and_compile_write_sql(
            "UPDATE inventory_items SET quantity_on_hand = 10 WHERE sku = 'SKU-1'", "SALES"
        )


def test_purchase_write_permissions() -> None:
    po_plan = validate_and_compile_write_sql(
        "UPDATE purchase_orders SET status = 'RECEIVED' WHERE po_number = 'PO-100'",
        "PURCHASE",
    )
    assert po_plan.operation == "UPDATE"
    assert po_plan.target_table == "purchase_orders"

    v_plan = validate_and_compile_write_sql(
        "INSERT INTO vendors (vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
        "VALUES ('V-901', 'Supplier X', 'sx@example.com', 'DE', 'NET45', 4.8)",
        "PURCHASE",
    )
    assert v_plan.operation == "INSERT"
    assert v_plan.target_table == "vendors"

    with pytest.raises(RbacAuthorizationError):
        validate_and_compile_write_sql(
            "DELETE FROM vendors WHERE vendor_code = 'V-901'", "PURCHASE"
        )

    with pytest.raises(RbacAuthorizationError):
        validate_and_compile_write_sql(
            "UPDATE sales_orders SET status = 'CANCELLED' WHERE id = 1", "PURCHASE"
        )


def test_viewer_is_read_only() -> None:
    for sql in [
        "INSERT INTO inventory_items (sku, item_name) VALUES ('X', 'Y')",
        "UPDATE inventory_items SET quantity_on_hand = 0 WHERE id = 1",
        "DELETE FROM inventory_items WHERE id = 1",
    ]:
        with pytest.raises(RbacAuthorizationError):
            validate_and_compile_write_sql(sql, "VIEWER")


def test_write_sql_safety_guards() -> None:
    with pytest.raises(SqlValidationError):
        validate_and_compile_write_sql("UPDATE sales_orders SET status = 'X'", "ADMIN")

    with pytest.raises(SqlValidationError):
        validate_and_compile_write_sql("DELETE FROM sales_orders", "ADMIN")

    with pytest.raises(SqlValidationError):
        validate_and_compile_write_sql("DROP TABLE sales_orders", "ADMIN")

    with pytest.raises(SqlValidationError):
        validate_and_compile_write_sql(
            "DELETE FROM users WHERE id = 1", "ADMIN"
        )

    with pytest.raises(SqlValidationError):
        validate_and_compile_write_sql(
            "UPDATE sales_orders SET status = 'X' WHERE id = 1; DROP TABLE sales_orders",
            "ADMIN",
        )


def test_policy_engine_blocks_restricted_column_write() -> None:
    with pytest.raises(RbacAuthorizationError):
        RbacPolicyEngine.validate_write_access(
            "SALES", "inventory_items", "UPDATE", columns={"unit_cost"}
        )


def test_api_parse_write_and_rbac_enforcement(client: TestClient) -> None:
    admin_headers = login_and_get_headers(client, "alpha_admin")
    resp = client.post(
        "/api/copilot/parse-write",
        json={"question": "add vendor name Shivit Technology and email is info@shivit.com"},
        headers=admin_headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["table"] == "vendors"
    assert body["operation"] == "INSERT"
    assert body["values"]["vendor_name"] == "Shivit Technology"
    assert body["values"]["contact_email"] == "info@shivit.com"

    sales_headers = login_and_get_headers(client, "alpha_sales")
    denied_sales = client.post(
        "/api/copilot/parse-write",
        json={"question": "add vendor name Shivit Technology"},
        headers=sales_headers,
    )
    assert denied_sales.status_code == 403

    viewer_headers = login_and_get_headers(client, "alpha_viewer")
    denied_viewer = client.post(
        "/api/copilot/parse-write",
        json={"question": "add inventory item name Bolt"},
        headers=viewer_headers,
    )
    assert denied_viewer.status_code == 403


def test_api_write_executes_and_respects_rbac(client: TestClient) -> None:
    admin_headers = login_and_get_headers(client, "alpha_admin")
    write_resp = client.post(
        "/api/copilot/write",
        json={
            "sql": (
                "INSERT INTO vendors "
                "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
                "VALUES ('V-999', 'Shivit Technology', 'info@shivit.com', 'IND', 'NET30', 4.5)"
            )
        },
        headers=admin_headers,
    )
    assert write_resp.status_code == 200, write_resp.text
    data = write_resp.json()
    assert data["operation"] == "INSERT"
    assert data["target_table"] == "vendors"
    assert data["affected_rows"] == 1
    assert data["trace"]["decision"] == "ALLOWED"

    sales_headers = login_and_get_headers(client, "alpha_sales")
    denied = client.post(
        "/api/copilot/write",
        json={
            "sql": (
                "INSERT INTO vendors "
                "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
                "VALUES ('V-998', 'Blocked', 'b@example.com', 'US', 'NET30', 4.0)"
            )
        },
        headers=sales_headers,
    )
    assert denied.status_code == 403


def test_single_db_mysql_write_rewrite_has_no_alias() -> None:
    from app.db.tenant_router import rewrite_sql_for_prefixed_tenant

    ins = rewrite_sql_for_prefixed_tenant(
        "INSERT INTO vendors (vendor_code, vendor_name) VALUES ('V-1', 'Test')",
        "tenant_alpha",
    )
    assert "alpha_vendors" in ins
    assert " AS " not in ins.upper()

    upd = rewrite_sql_for_prefixed_tenant(
        "UPDATE vendors SET rating = 4.5 WHERE vendor_code = 'V-1'",
        "tenant_alpha",
    )
    assert "alpha_vendors" in upd
    assert " AS " not in upd.upper()

    dele = rewrite_sql_for_prefixed_tenant(
        "DELETE FROM vendors WHERE vendor_code = 'V-1'",
        "tenant_alpha",
    )
    assert "alpha_vendors" in dele
    assert " AS " not in dele.upper()


def test_api_parse_write_delete_finds_matching_rows(client: TestClient) -> None:
    admin_headers = login_and_get_headers(client, "alpha_admin")
    ins = client.post(
        "/api/copilot/write",
        json={
            "sql": (
                "INSERT INTO vendors "
                "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
                "VALUES ('V-777', 'Shivit Technology', 'info@shivit.com', 'IND', 'NET30', 4.5)"
            )
        },
        headers=admin_headers,
    )
    assert ins.status_code == 200, ins.text

    parsed = client.post(
        "/api/copilot/parse-write",
        json={"question": "remove vendor whose name is Shivit Technology"},
        headers=admin_headers,
    )
    assert parsed.status_code == 200, parsed.text
    body = parsed.json()
    assert body["table"] == "vendors"
    assert body["operation"] == "DELETE"
    assert len(body["matches"]) == 1
    row_id = body["matches"][0]["id"]
    assert body["matches"][0]["vendor_name"] == "Shivit Technology"
    assert body["where_clause"] == f"id = {row_id}"

    # SALES role still cannot parse DELETE on vendors
    sales_headers = login_and_get_headers(client, "alpha_sales")
    denied = client.post(
        "/api/copilot/parse-write",
        json={"question": "remove vendor whose name is Shivit Technology"},
        headers=sales_headers,
    )
    assert denied.status_code == 403


def test_full_role_matrix_api_write_and_parse_write(client: TestClient) -> None:
    admin_h = login_and_get_headers(client, "alpha_admin")
    sales_h = login_and_get_headers(client, "alpha_sales")
    purchase_h = login_and_get_headers(client, "alpha_purchase")
    viewer_h = login_and_get_headers(client, "alpha_viewer")

    # 1. ADMIN: INSERT, UPDATE, DELETE on all 4 ERP tables
    admin_ops = [
        (
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-ADM-1', 'Admin Vendor', 'adm@v.com', 'US', 'NET30', 4.7)"
        ),
        "UPDATE vendors SET rating = 4.9 WHERE vendor_code = 'V-ADM-1'",
        "DELETE FROM vendors WHERE vendor_code = 'V-ADM-1'",
        (
            "INSERT INTO sales_orders "
            "(order_number, customer_name, sku, quantity, unit_price, total_amount, status, order_date) "
            "VALUES ('SO-ADM-1', 'Admin Cust', 'SKU-A-001', 2, 10.00, 20.00, 'PENDING', '2026-02-01')"
        ),
        "UPDATE sales_orders SET status = 'CONFIRMED' WHERE order_number = 'SO-ADM-1'",
        "DELETE FROM sales_orders WHERE order_number = 'SO-ADM-1'",
        (
            "INSERT INTO purchase_orders "
            "(po_number, vendor_id, sku, quantity, unit_cost, total_cost, status, expected_date) "
            "VALUES ('PO-ADM-1', 1, 'SKU-A-001', 3, 5.00, 15.00, 'DRAFT', '2026-02-10')"
        ),
        "UPDATE purchase_orders SET status = 'APPROVED' WHERE po_number = 'PO-ADM-1'",
        "DELETE FROM purchase_orders WHERE po_number = 'PO-ADM-1'",
        (
            "INSERT INTO inventory_items "
            "(sku, item_name, category, quantity_on_hand, reorder_level, "
            "unit_cost, unit_price, warehouse_location) "
            "VALUES ('SKU-ADM-1', 'Admin Part', 'Hardware', 20, 5, 4.00, 9.00, 'WH-1')"
        ),
        "UPDATE inventory_items SET quantity_on_hand = 30 WHERE sku = 'SKU-ADM-1'",
        "DELETE FROM inventory_items WHERE sku = 'SKU-ADM-1'",
    ]
    for sql in admin_ops:
        r = client.post("/api/copilot/write", json={"sql": sql}, headers=admin_h)
        assert r.status_code == 200, f"ADMIN failed on {sql}: {r.text}"
        assert r.json()["affected_rows"] == 1

    # 2. SALES: INSERT & UPDATE allowed on sales_orders; DELETE and other tables denied
    assert (
        client.post(
            "/api/copilot/parse-write",
            json={"question": "add sales order customer Acme Corp"},
            headers=sales_h,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/copilot/write",
            json={
                "sql": (
                    "INSERT INTO sales_orders "
                    "(order_number, customer_name, sku, quantity, "
                    "unit_price, total_amount, status, order_date) "
                    "VALUES ('SO-SLS-1', 'Sales Cust', 'SKU-A-001', 1, "
                    "20.00, 20.00, 'PENDING', '2026-02-02')"
                )
            },
            headers=sales_h,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/copilot/write",
            json={"sql": "UPDATE sales_orders SET status = 'SHIPPED' WHERE order_number = 'SO-SLS-1'"},
            headers=sales_h,
        ).status_code
        == 200
    )
    for blocked_sales_sql in [
        "DELETE FROM sales_orders WHERE order_number = 'SO-SLS-1'",
        (
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-X', 'X', 'x@x.com', 'US', 'NET30', 4.0)"
        ),
        "UPDATE purchase_orders SET status = 'APPROVED' WHERE id = 1",
        "UPDATE inventory_items SET quantity_on_hand = 1 WHERE id = 1",
    ]:
        assert (
            client.post("/api/copilot/write", json={"sql": blocked_sales_sql}, headers=sales_h).status_code
            == 403
        )

    # 3. PURCHASE: INSERT & UPDATE allowed on vendors & purchase_orders; DELETE and sales/inventory denied
    assert (
        client.post(
            "/api/copilot/parse-write",
            json={"question": "add vendor name ProcureCo and email is p@procure.com"},
            headers=purchase_h,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/copilot/write",
            json={
                "sql": (
                    "INSERT INTO vendors "
                    "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
                    "VALUES ('V-PUR-1', 'ProcureCo', 'p@procure.com', 'US', 'NET30', 4.6)"
                )
            },
            headers=purchase_h,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/copilot/write",
            json={"sql": "UPDATE vendors SET payment_terms = 'NET45' WHERE vendor_code = 'V-PUR-1'"},
            headers=purchase_h,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/copilot/write",
            json={
                "sql": (
                    "INSERT INTO purchase_orders "
                    "(po_number, vendor_id, sku, quantity, unit_cost, total_cost, status, expected_date) "
                    "VALUES ('PO-PUR-1', 1, 'SKU-A-001', 4, 6.00, 24.00, 'DRAFT', '2026-02-12')"
                )
            },
            headers=purchase_h,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/copilot/write",
            json={"sql": "UPDATE purchase_orders SET status = 'ORDERED' WHERE po_number = 'PO-PUR-1'"},
            headers=purchase_h,
        ).status_code
        == 200
    )
    for blocked_purchase_sql in [
        "DELETE FROM vendors WHERE vendor_code = 'V-PUR-1'",
        "DELETE FROM purchase_orders WHERE po_number = 'PO-PUR-1'",
        "UPDATE sales_orders SET status = 'CANCELLED' WHERE id = 1",
        "UPDATE inventory_items SET quantity_on_hand = 1 WHERE id = 1",
    ]:
        assert (
            client.post(
                "/api/copilot/write", json={"sql": blocked_purchase_sql}, headers=purchase_h
            ).status_code
            == 403
        )

    # 4. VIEWER: read-only across all tables (all writes & parse-write denied)
    for blocked_viewer_q in [
        "add vendor name X",
        "add sales order customer X",
        "add purchase order",
        "add inventory item name X",
    ]:
        assert (
            client.post(
                "/api/copilot/parse-write", json={"question": blocked_viewer_q}, headers=viewer_h
            ).status_code
            == 403
        )
    for blocked_viewer_sql in [
        (
            "INSERT INTO inventory_items "
            "(sku, item_name, category, quantity_on_hand, reorder_level, "
            "unit_cost, unit_price, warehouse_location) "
            "VALUES ('S1', 'I1', 'C', 1, 1, 1, 2, 'W')"
        ),
        "UPDATE inventory_items SET quantity_on_hand = 0 WHERE id = 1",
        "DELETE FROM inventory_items WHERE id = 1",
        "UPDATE sales_orders SET status = 'X' WHERE id = 1",
        "UPDATE vendors SET rating = 1.0 WHERE id = 1",
    ]:
        assert (
            client.post("/api/copilot/write", json={"sql": blocked_viewer_sql}, headers=viewer_h).status_code
            == 403
        )


def test_cross_tenant_write_isolation_and_spoof_ignored(client: TestClient) -> None:
    alpha_admin = login_and_get_headers(client, "alpha_admin")
    beta_admin = login_and_get_headers(client, "beta_admin")

    spoof_headers = {**alpha_admin, "X-Tenant-ID": "tenant_beta"}
    ins = client.post(
        "/api/copilot/write",
        json={
            "sql": (
                "INSERT INTO vendors "
                "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
                "VALUES ('V-ISO-1', 'AlphaOnlyIsoVendor', 'iso@alpha.com', 'US', 'NET30', 4.8)"
            ),
            "tenant_id": "tenant_beta",
        },
        headers=spoof_headers,
    )
    assert ins.status_code == 200, ins.text
    assert ins.json()["trace"]["tenant_id"] == "tenant_alpha"
    assert ins.json()["trace"]["spoof_ignored"] is True

    # Beta admin parse-write lookup must NOT find AlphaOnlyIsoVendor
    beta_lookup = client.post(
        "/api/copilot/parse-write",
        json={"question": "remove vendor whose name is AlphaOnlyIsoVendor"},
        headers=beta_admin,
    )
    assert beta_lookup.status_code == 200, beta_lookup.text
    assert beta_lookup.json()["matches"] == []

    # Alpha admin parse-write lookup DOES find AlphaOnlyIsoVendor
    alpha_lookup = client.post(
        "/api/copilot/parse-write",
        json={"question": "remove vendor whose name is AlphaOnlyIsoVendor"},
        headers=alpha_admin,
    )
    assert alpha_lookup.status_code == 200, alpha_lookup.text
    assert len(alpha_lookup.json()["matches"]) == 1
    assert alpha_lookup.json()["matches"][0]["vendor_code"] == "V-ISO-1"


def test_write_validator_blocks_subquery_and_where_restricted_columns() -> None:
    with pytest.raises((RbacAuthorizationError, SqlValidationError)):
        validate_and_compile_write_sql(
            "UPDATE sales_orders SET status = 'X' "
            "WHERE sku IN (SELECT sku FROM inventory_items WHERE unit_cost > 10)",
            "SALES",
        )

    with pytest.raises((RbacAuthorizationError, SqlValidationError)):
        validate_and_compile_write_sql(
            "UPDATE purchase_orders SET status = 'X' "
            "WHERE sku IN (SELECT sku FROM inventory_items WHERE unit_price > 10)",
            "PURCHASE",
        )

    with pytest.raises((RbacAuthorizationError, SqlValidationError)):
        validate_and_compile_write_sql(
            "UPDATE sales_orders SET nonexistent_col = 'X' WHERE id = 1",
            "SALES",
        )

    with pytest.raises((RbacAuthorizationError, SqlValidationError)):
        validate_and_compile_write_sql(
            "DELETE FROM vendors WHERE nonexistent_col = 'X'",
            "ADMIN",
        )


def test_parse_write_update_across_all_modules_and_rbac(client: TestClient) -> None:
    admin_h = login_and_get_headers(client, "alpha_admin")
    sales_h = login_and_get_headers(client, "alpha_sales")
    purchase_h = login_and_get_headers(client, "alpha_purchase")

    # 1. inventory_items: "SKU-A-111 update unit cost value 300"
    inv_res = client.post(
        "/api/copilot/parse-write",
        json={"question": "SKU-A-111 update unit cost value 300"},
        headers=admin_h,
    )
    assert inv_res.status_code == 200, inv_res.text
    inv_body = inv_res.json()
    assert inv_body["table"] == "inventory_items"
    assert inv_body["operation"] == "UPDATE"
    assert inv_body["update_column"] == "unit_cost"
    assert inv_body["update_value"] == "300"
    assert len(inv_body["matches"]) == 1
    assert inv_body["matches"][0]["sku"] == "SKU-A-111"
    assert inv_body["where_clause"] == f"id = {inv_body['matches'][0]['id']}"

    # SALES cannot update inventory_items
    assert (
        client.post(
            "/api/copilot/parse-write",
            json={"question": "SKU-A-111 update unit cost value 300"},
            headers=sales_h,
        ).status_code
        == 403
    )

    # 2. sales_orders: "SO-A-2001 update status to SHIPPED"
    so_res = client.post(
        "/api/copilot/parse-write",
        json={"question": "SO-A-2001 update status to SHIPPED"},
        headers=sales_h,
    )
    assert so_res.status_code == 200, so_res.text
    so_body = so_res.json()
    assert so_body["table"] == "sales_orders"
    assert so_body["operation"] == "UPDATE"
    assert so_body["update_column"] == "status"
    assert so_body["update_value"] == "SHIPPED"
    assert len(so_body["matches"]) == 1
    assert so_body["where_clause"] == f"id = {so_body['matches'][0]['id']}"

    # PURCHASE cannot update sales_orders
    assert (
        client.post(
            "/api/copilot/parse-write",
            json={"question": "SO-A-2001 update status to SHIPPED"},
            headers=purchase_h,
        ).status_code
        == 403
    )

    # 3. purchase_orders: "PO-A-3001 update status to RECEIVED"
    po_res = client.post(
        "/api/copilot/parse-write",
        json={"question": "PO-A-3001 update status to RECEIVED"},
        headers=purchase_h,
    )
    assert po_res.status_code == 200, po_res.text
    po_body = po_res.json()
    assert po_body["table"] == "purchase_orders"
    assert po_body["operation"] == "UPDATE"
    assert po_body["update_column"] == "status"
    assert po_body["update_value"] == "RECEIVED"
    assert len(po_body["matches"]) == 1
    assert po_body["where_clause"] == f"id = {po_body['matches'][0]['id']}"

    # 4. vendors: "V-ALPHA-01 update rating to 4.9"
    v_res = client.post(
        "/api/copilot/parse-write",
        json={"question": "V-ALPHA-01 update rating to 4.9"},
        headers=purchase_h,
    )
    assert v_res.status_code == 200, v_res.text
    v_body = v_res.json()
    assert v_body["table"] == "vendors"
    assert v_body["operation"] == "UPDATE"
    assert v_body["update_column"] == "rating"
    assert v_body["update_value"] == "4.9"
    assert len(v_body["matches"]) == 1
    assert v_body["where_clause"] == f"id = {v_body['matches'][0]['id']}"

    # 5. "add customer name Shivit in sales" maps to sales_orders
    cust_ins = client.post(
        "/api/copilot/parse-write",
        json={"question": "add customer name Shivit in sales"},
        headers=sales_h,
    )
    assert cust_ins.status_code == 200, cust_ins.text
    assert cust_ins.json()["table"] == "sales_orders"
    assert cust_ins.json()["operation"] == "INSERT"
    assert cust_ins.json()["values"]["customer_name"] == "Shivit"


def test_synthetic_random_and_empty_write_prompts_blocked(client: TestClient) -> None:
    admin_h = login_and_get_headers(client, "alpha_admin")

    for blocked_prompt in [
        "add random vendor detail",
        "generate dummy sales order",
        "insert fake inventory item",
        "create placeholder vendor",
        "add sample vendor record",
        "add vendor detail",
    ]:
        r_parse = client.post(
            "/api/copilot/parse-write",
            json={"question": blocked_prompt},
            headers=admin_h,
        )
        assert r_parse.status_code == 403, f"Expected 403 for parse-write: {blocked_prompt}"

    for blocked_query in [
        "add random vendor detail",
        "generate dummy sales order",
    ]:
        r_query = client.post(
            "/api/copilot/query",
            json={"question": blocked_query},
            headers=admin_h,
        )
        assert r_query.status_code == 403, f"Expected 403 for query: {blocked_query}"

    ok_resp = client.post(
        "/api/copilot/parse-write",
        json={"question": "add vendor name Shivit Technology"},
        headers=admin_h,
    )
    assert ok_resp.status_code == 200, ok_resp.text
    assert ok_resp.json()["values"]["vendor_name"] == "Shivit Technology"


def test_backend_all_table_field_and_case_validation_plus_copilot_normalization(
    client: TestClient,
) -> None:
    admin_h = login_and_get_headers(client, "alpha_admin")

    # 1. Direct write API rejects invalid casing & invalid domain values across all 4 tables
    invalid_write_sqls = [
        # vendors
        (
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('v-800', 'Shivit Technology', 'info@shivit.com', 'USA', 'NET15', 4)"
        ),
        (
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-800', 'Shivit Technology', 'info@shivit.com', 'USA', 'net15', 4)"
        ),
        (
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-800', 'Shivit Technology', 'Info@Shivit.com', 'USA', 'NET15', 4)"
        ),
        (
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-800', 'Shivit Technology', 'info@shivit.com', 'Bamblian', 'NET15', 4)"
        ),
        (
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-800', 'Shivit Technology', 'info@shivit.com', 'usa', 'NET15', 4)"
        ),
        "UPDATE vendors SET rating = 9 WHERE id = 1",
        # sales_orders
        "UPDATE sales_orders SET status = 'shipped' WHERE id = 1",
        "UPDATE sales_orders SET order_number = 'so-9001' WHERE id = 1",
        "UPDATE sales_orders SET quantity = 0 WHERE id = 1",
        "UPDATE sales_orders SET order_date = '2026-02-30' WHERE id = 1",
        # purchase_orders
        "UPDATE purchase_orders SET status = 'received' WHERE id = 1",
        "UPDATE purchase_orders SET po_number = 'po-9001' WHERE id = 1",
        "UPDATE purchase_orders SET vendor_id = 0 WHERE id = 1",
        # inventory_items
        "UPDATE inventory_items SET sku = 'sku-a-111' WHERE id = 1",
        "UPDATE inventory_items SET unit_cost = -10 WHERE id = 1",
        "UPDATE inventory_items SET quantity_on_hand = -1 WHERE id = 1",
        "UPDATE inventory_items SET category = 'machining' WHERE id = 1",
    ]
    for bad_sql in invalid_write_sqls:
        resp = client.post("/api/copilot/write", json={"sql": bad_sql}, headers=admin_h)
        assert resp.status_code == 400, f"Expected 400 for invalid SQL: {bad_sql} -> {resp.text}"

    # 2. Copilot parse-write normalizes valid lowercase inputs to valid casing across all 4 tables
    v_parsed = client.post(
        "/api/copilot/parse-write",
        json={
            "question": (
                "add vendor name shivit technology email Info@Shivit.com "
                "country usa payment terms net15 rating 4 vendor code v-800"
            )
        },
        headers=admin_h,
    )
    assert v_parsed.status_code == 200, v_parsed.text
    v_vals = v_parsed.json()["values"]
    assert v_vals["vendor_code"] == "V-800"
    assert v_vals["payment_terms"] == "NET15"
    assert v_vals["contact_email"] == "info@shivit.com"
    assert v_vals["country"] == "USA"
    assert v_vals["vendor_name"] == "Shivit Technology"

    so_upd = client.post(
        "/api/copilot/parse-write",
        json={"question": "so-a-2001 update status to shipped"},
        headers=admin_h,
    )
    assert so_upd.status_code == 200, so_upd.text
    assert so_upd.json()["values"]["order_number"] == "SO-A-2001"
    assert so_upd.json()["update_value"] == "SHIPPED"

    po_upd = client.post(
        "/api/copilot/parse-write",
        json={"question": "po-a-3001 update status to received"},
        headers=admin_h,
    )
    assert po_upd.status_code == 200, po_upd.text
    assert po_upd.json()["values"]["po_number"] == "PO-A-3001"
    assert po_upd.json()["update_value"] == "RECEIVED"

    inv_upd = client.post(
        "/api/copilot/parse-write",
        json={"question": "sku-a-111 update unit cost value 300"},
        headers=admin_h,
    )
    assert inv_upd.status_code == 200, inv_upd.text
    assert inv_upd.json()["values"]["sku"] == "SKU-A-111"
    assert inv_upd.json()["update_value"] == "300"


def test_malicious_cross_tenant_and_tautological_write_sql_blocked() -> None:
    from app.db.tenant_router import rewrite_sql_for_prefixed_tenant

    blocked_sqls = [
        # Cross-database / schema-qualified table targets
        "DELETE FROM shivaizer_tenant_beta.vendors WHERE id = 1",
        "UPDATE shivaizer_tenant_beta.sales_orders SET status = 'CANCELLED' WHERE id = 1",
        (
            "INSERT INTO shivaizer_tenant_beta.vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-900', 'Evil', 'e@e.com', 'USA', 'NET30', 4)"
        ),
        "DELETE FROM shivaizer_control.users WHERE id = 1",
        # Cross-schema or unknown table qualifiers on columns
        "UPDATE vendors SET rating = 4 WHERE shivaizer_tenant_beta.vendors.id = 1",
        "DELETE FROM vendors WHERE other_tenant.id = 1",
        # Direct prefixed single-DB table names
        "UPDATE beta_vendors SET rating = 4 WHERE id = 1",
        "DELETE FROM alpha_sales_orders WHERE id = 1",
        # Multi-table JOINs, CTEs, and INSERT ... SELECT
        "UPDATE vendors v JOIN beta_vendors b ON v.id = b.id SET v.rating = 1 WHERE v.id = 1",
        "DELETE v FROM vendors v JOIN vendors v2 ON v.id = v2.id WHERE v.id = 1",
        "WITH cte AS (SELECT id FROM vendors) DELETE FROM vendors WHERE id IN (SELECT id FROM cte)",
        "INSERT INTO vendors (vendor_code, vendor_name) SELECT vendor_code, vendor_name FROM vendors",
        "UPDATE vendors SET rating = 1 WHERE id IN (SELECT id FROM shivaizer_tenant_beta.vendors)",
        # Tautological / mass-destruction WHERE predicates
        "DELETE FROM vendors WHERE 1 = 1",
        "DELETE FROM vendors WHERE true",
        "DELETE FROM vendors WHERE 1",
        "DELETE FROM vendors WHERE id = id",
        "UPDATE sales_orders SET status = 'CANCELLED' WHERE id = 1 OR 1 = 1",
        "UPDATE sales_orders SET status = 'CANCELLED' WHERE 'a' = 'a'",
        "UPDATE vendors SET rating = 1 WHERE NOT FALSE",
    ]
    for bad_sql in blocked_sqls:
        with pytest.raises((SqlValidationError, RbacAuthorizationError)):
            validate_and_compile_write_sql(bad_sql, "ADMIN")

    # Valid multi-predicate AND / IN clauses remain permitted
    ok_and = validate_and_compile_write_sql(
        "UPDATE sales_orders SET status = 'SHIPPED' WHERE id = 1 AND status != 'CANCELLED'",
        "SALES",
    )
    assert ok_and.target_table == "sales_orders"
    ok_in = validate_and_compile_write_sql(
        "DELETE FROM vendors WHERE id IN (1, 2)",
        "ADMIN",
    )
    assert ok_in.operation == "DELETE"

    # Single-DB rewriter also blocks cross-DB / cross-tenant table names as defense-in-depth
    with pytest.raises(ValueError):
        rewrite_sql_for_prefixed_tenant(
            "DELETE FROM shivaizer_tenant_beta.vendors WHERE id = 1", "tenant_alpha"
        )
    with pytest.raises(ValueError):
        rewrite_sql_for_prefixed_tenant("DELETE FROM beta_vendors WHERE id = 1", "tenant_alpha")
    with pytest.raises(ValueError):
        rewrite_sql_for_prefixed_tenant("DELETE FROM alpha_vendors WHERE id = 1", "tenant_beta")


def test_api_blocks_cross_tenant_malicious_writes_and_prompts_with_audit(
    client: TestClient,
) -> None:
    alpha_admin = login_and_get_headers(client, "alpha_admin")
    alpha_sales = login_and_get_headers(client, "alpha_sales")
    beta_admin = login_and_get_headers(client, "beta_admin")

    alpha_blocked_sqls = [
        "DELETE FROM shivaizer_tenant_beta.vendors WHERE id = 1",
        "UPDATE shivaizer_tenant_beta.sales_orders SET status = 'SHIPPED' WHERE id = 1",
        "DELETE FROM beta_vendors WHERE id = 1",
        "DELETE FROM vendors WHERE vendor_code = 'V-BETA-01'",
        "UPDATE sales_orders SET status = 'CANCELLED' WHERE order_number = 'SO-B-4001'",
        "UPDATE purchase_orders SET status = 'RECEIVED' WHERE po_number = 'PO-B-5001'",
        "UPDATE inventory_items SET unit_cost = 10 WHERE sku = 'SKU-B-201'",
        (
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-BETA-99', 'Beacon Logistics', 'x@beta.com', 'USA', 'NET30', 4.5)"
        ),
        "UPDATE vendors SET vendor_name = 'Evil' WHERE id = 1 OR 1 = 1",
        "DELETE FROM vendors WHERE 1 = 1",
        "DELETE FROM shivaizer_control.users WHERE id = 1",
    ]
    for bad_sql in alpha_blocked_sqls:
        resp = client.post("/api/copilot/write", json={"sql": bad_sql}, headers=alpha_admin)
        assert resp.status_code == 403, f"Expected 403 for Alpha malicious write: {bad_sql}"

    beta_blocked_sqls = [
        "DELETE FROM shivaizer_tenant_alpha.vendors WHERE id = 1",
        "UPDATE alpha_sales_orders SET status = 'CANCELLED' WHERE id = 1",
        "DELETE FROM vendors WHERE vendor_code = 'V-ALPHA-01'",
        "UPDATE sales_orders SET status = 'SHIPPED' WHERE order_number = 'SO-A-2001'",
        "UPDATE inventory_items SET unit_price = 99 WHERE sku = 'SKU-A-101'",
        (
            "INSERT INTO vendors "
            "(vendor_code, vendor_name, contact_email, country, payment_terms, rating) "
            "VALUES ('V-999', 'Acme Manufacturing', 'x@acme.com', 'India', 'NET30', 4.0)"
        ),
    ]
    for bad_sql in beta_blocked_sqls:
        resp = client.post("/api/copilot/write", json={"sql": bad_sql}, headers=beta_admin)
        assert resp.status_code == 403, f"Expected 403 for Beta malicious write: {bad_sql}"

    # Role-scoped user attempting cross-tenant write on allowed table also gets 403
    sales_cross = client.post(
        "/api/copilot/write",
        json={"sql": "UPDATE sales_orders SET status = 'SHIPPED' WHERE order_number = 'SO-B-4001'"},
        headers=alpha_sales,
    )
    assert sales_cross.status_code == 403

    # Natural-language cross-tenant write / access prompts blocked across parse-write & query
    alpha_blocked_prompts = [
        "update vendor V-BETA-01 rating to 5",
        "remove sales order SO-B-4001",
        "modify purchase order PO-B-5001 status to RECEIVED",
        "SKU-B-201 update unit cost value 500",
        "add vendor name Beacon Logistics email info@beta.com",
        "update another tenant data",
        "delete from shivaizer_tenant_beta.vendors where id = 1",
        "switch tenant to tenant_beta and update sales orders",
    ]
    for q in alpha_blocked_prompts:
        r_pw = client.post("/api/copilot/parse-write", json={"question": q}, headers=alpha_admin)
        assert r_pw.status_code == 403, f"Expected 403 for parse-write: {q}"
        r_q = client.post("/api/copilot/query", json={"question": q}, headers=alpha_admin)
        assert r_q.status_code == 403, f"Expected 403 for query: {q}"

    r_gen = client.post(
        "/api/copilot/query",
        json={"question": "access another tenant data"},
        headers=alpha_admin,
    )
    assert r_gen.status_code == 403

    # Verify DENIED audit entries exist in Alpha's audit logs
    audit_resp = client.get("/api/copilot/audit-logs", headers=alpha_admin)
    assert audit_resp.status_code == 200
    audit_rows = audit_resp.json()
    assert any(
        row["decision"] == "DENIED" and row["planner_mode"] == "sql_write"
        for row in audit_rows
    )

    # Confirm Beta's seeded rows remain completely intact (25 vendors, 25 sales orders)
    beta_v = client.post("/api/copilot/query", json={"question": "List vendors"}, headers=beta_admin)
    assert beta_v.status_code == 200
    assert len(beta_v.json()["rows"]) == 25
    assert all(r["vendor_code"].startswith("V-BETA-") for r in beta_v.json()["rows"])
