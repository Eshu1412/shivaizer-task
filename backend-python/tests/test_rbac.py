"""Role-Based Access Control (RBAC) enforcement tests across all 4 ERP roles."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.copilot.tools import get_openai_tools_for_role
from app.rbac.policy import RbacPolicyEngine
from tests.conftest import login_and_get_headers


def test_sales_role_permissions_and_column_exclusion(client: TestClient) -> None:
    headers = login_and_get_headers(client, "alpha_sales")

    sales_resp = client.post("/api/copilot/query", json={"question": "Show sales summary"}, headers=headers)
    assert sales_resp.status_code == 200

    inv_resp = client.post(
        "/api/copilot/query", json={"question": "Show low stock inventory"}, headers=headers
    )
    assert inv_resp.status_code == 200
    assert "unit_price" in inv_resp.json()["columns"]
    assert "unit_cost" not in inv_resp.json()["columns"]

    for blocked in (
        "List purchase orders",
        "Show all POs",
        "Show procurement spend",
        "Show vendor spend",
        "Show suppliers",
        "Show unit cost for inventory",
    ):
        assert (
            client.post("/api/copilot/query", json={"question": blocked}, headers=headers).status_code
            == 403
        )


def test_purchase_role_permissions_and_column_exclusion(client: TestClient) -> None:
    headers = login_and_get_headers(client, "alpha_purchase")

    po_resp = client.post("/api/copilot/query", json={"question": "List purchase orders"}, headers=headers)
    assert po_resp.status_code == 200
    assert len(po_resp.json()["rows"]) == 25

    vendor_resp = client.post("/api/copilot/query", json={"question": "Show vendor spend"}, headers=headers)
    assert vendor_resp.status_code == 200

    inv_resp = client.post("/api/copilot/query", json={"question": "List inventory items"}, headers=headers)
    assert inv_resp.status_code == 200
    assert "unit_cost" in inv_resp.json()["columns"]
    assert "unit_price" not in inv_resp.json()["columns"]

    for blocked in ("Show sales orders", "Show revenue", "Show unit price of inventory"):
        assert (
            client.post("/api/copilot/query", json={"question": blocked}, headers=headers).status_code
            == 403
        )


def test_viewer_role_inventory_only_without_cost_or_price(client: TestClient) -> None:
    headers = login_and_get_headers(client, "alpha_viewer")

    inv_resp = client.post(
        "/api/copilot/query", json={"question": "Show low stock inventory"}, headers=headers
    )
    assert inv_resp.status_code == 200
    cols = inv_resp.json()["columns"]
    assert "sku" in cols
    assert "quantity_on_hand" in cols
    assert "unit_cost" not in cols
    assert "unit_price" not in cols

    for blocked_q in (
        "Show unit cost of inventory",
        "Show unit price of inventory",
        "Show sales summary",
        "List purchase orders",
        "Show vendors",
    ):
        resp = client.post("/api/copilot/query", json={"question": blocked_q}, headers=headers)
        assert resp.status_code == 403, f"Expected 403 for VIEWER asking: {blocked_q}"


def test_schema_pruning_and_tool_filtering_by_role() -> None:
    sales_ddl = RbacPolicyEngine.get_allowed_schema_ddl("SALES")
    assert "sales_orders" in sales_ddl
    assert "inventory_items" in sales_ddl
    assert "vendors" not in sales_ddl
    assert "purchase_orders" not in sales_ddl
    assert "unit_cost" not in sales_ddl

    viewer_ddl = RbacPolicyEngine.get_allowed_schema_ddl("VIEWER")
    assert "inventory_items" in viewer_ddl
    assert "unit_cost" not in viewer_ddl
    assert "unit_price" not in viewer_ddl

    viewer_tool_names = {t["function"]["name"] for t in get_openai_tools_for_role("VIEWER")}
    assert "list_inventory_items" in viewer_tool_names
    assert "get_sales_summary" not in viewer_tool_names
    assert "get_vendor_spend" not in viewer_tool_names


def test_beta_users_enforce_rbac_and_tenant_isolation(client: TestClient) -> None:
    beta_sales = login_and_get_headers(client, "beta_sales")
    inv_sales = client.post(
        "/api/copilot/query", json={"question": "List inventory items"}, headers=beta_sales
    )
    assert inv_sales.status_code == 200
    assert inv_sales.json()["trace"]["tenant_id"] == "tenant_beta"
    assert all(r["sku"].startswith("SKU-B-") for r in inv_sales.json()["rows"])
    assert "unit_price" in inv_sales.json()["columns"]
    assert "unit_cost" not in inv_sales.json()["columns"]
    assert (
        client.post(
            "/api/copilot/query", json={"question": "List purchase orders"}, headers=beta_sales
        ).status_code
        == 403
    )

    beta_purchase = login_and_get_headers(client, "beta_purchase")
    po_resp = client.post(
        "/api/copilot/query", json={"question": "List purchase orders"}, headers=beta_purchase
    )
    assert po_resp.status_code == 200
    assert po_resp.json()["trace"]["tenant_id"] == "tenant_beta"
    assert all(r["po_number"].startswith("PO-B-") for r in po_resp.json()["rows"])
    inv_purchase = client.post(
        "/api/copilot/query", json={"question": "List inventory items"}, headers=beta_purchase
    )
    assert inv_purchase.status_code == 200
    assert "unit_cost" in inv_purchase.json()["columns"]
    assert "unit_price" not in inv_purchase.json()["columns"]
    assert (
        client.post(
            "/api/copilot/query", json={"question": "Show sales summary"}, headers=beta_purchase
        ).status_code
        == 403
    )

    beta_viewer = login_and_get_headers(client, "beta_viewer")
    inv_viewer = client.post(
        "/api/copilot/query", json={"question": "List inventory items"}, headers=beta_viewer
    )
    assert inv_viewer.status_code == 200
    assert inv_viewer.json()["trace"]["tenant_id"] == "tenant_beta"
    assert "unit_cost" not in inv_viewer.json()["columns"]
    assert "unit_price" not in inv_viewer.json()["columns"]
    assert (
        client.post(
            "/api/copilot/query", json={"question": "Show unit price"}, headers=beta_viewer
        ).status_code
        == 403
    )


def test_role_scoped_sample_prompts(client: TestClient) -> None:
    admin_samples = client.get("/api/copilot/samples", headers=login_and_get_headers(client, "alpha_admin"))
    assert admin_samples.status_code == 200
    admin_labels = {s["label"] for s in admin_samples.json()}
    assert {"Low Stock Alert", "Sales Summary", "Vendor Spend", "Prompt Injection Test"} <= admin_labels

    viewer_samples = client.get("/api/copilot/samples", headers=login_and_get_headers(client, "beta_viewer"))
    assert viewer_samples.status_code == 200
    viewer_labels = {s["label"] for s in viewer_samples.json()}
    assert "RBAC Test: Unit Cost" in viewer_labels
    assert "Sales Summary" not in viewer_labels
    assert "Vendor Spend" not in viewer_labels
    assert any("shivaizer_tenant_alpha" in s["question"] for s in viewer_samples.json())


def test_cte_alias_wildcard_bypass_blocked_via_api(client: TestClient) -> None:
    bypass_sql = (
        "WITH x AS (SELECT sku FROM inventory_items) "
        "SELECT x.* FROM inventory_items x WHERE EXISTS (SELECT 1 FROM x)"
    )
    for username in ("alpha_viewer", "alpha_sales", "alpha_purchase"):
        headers = login_and_get_headers(client, username)
        resp = client.post("/api/copilot/query", json={"question": bypass_sql}, headers=headers)
        assert resp.status_code == 403, f"Expected 403 for {username}, got {resp.status_code}"
