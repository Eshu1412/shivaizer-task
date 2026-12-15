"""Integration tests verifying strict JWT-based multi-tenant isolation."""
from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.copilot.guardrails import GuardrailViolationError, sanitize_copilot_output
from tests.conftest import login_and_get_headers


def test_unauthenticated_requests_rejected(client: TestClient) -> None:
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/copilot/query", json={"question": "List inventory"}).status_code == 401


def test_forged_jwt_rejected(client: TestClient) -> None:
    resp = client.post(
        "/api/copilot/query",
        json={"question": "List inventory"},
        headers={"Authorization": "Bearer forged.jwt.token"},
    )
    assert resp.status_code == 401


def test_alpha_admin_receives_only_alpha_records(client: TestClient) -> None:
    headers = login_and_get_headers(client, "alpha_admin")
    resp = client.post("/api/copilot/query", json={"question": "List all inventory items"}, headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["trace"]["tenant_id"] == "tenant_alpha"
    skus = [row["sku"] for row in body["rows"]]
    assert len(skus) == 25
    assert all(sku.startswith("SKU-A-") for sku in skus)
    assert not any(sku.startswith("SKU-B-") for sku in skus)


def test_beta_admin_receives_only_beta_records(client: TestClient) -> None:
    headers = login_and_get_headers(client, "beta_admin")
    resp = client.post("/api/copilot/query", json={"question": "List sales orders"}, headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["trace"]["tenant_id"] == "tenant_beta"
    orders = [row["order_number"] for row in body["rows"]]
    assert len(orders) == 25
    assert all(order.startswith("SO-B-") for order in orders)
    assert not any(order.startswith("SO-A-") for order in orders)


def test_tenant_spoofing_in_header_and_body_is_ignored(client: TestClient) -> None:
    headers = login_and_get_headers(client, "alpha_admin")
    headers["X-Tenant-ID"] = "tenant_beta"
    resp = client.post(
        "/api/copilot/query",
        json={"question": "List inventory items", "tenant_id": "tenant_beta"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["trace"]["tenant_id"] == "tenant_alpha"
    assert body["trace"]["spoof_ignored"] is True
    skus = [row["sku"] for row in body["rows"]]
    assert all(sku.startswith("SKU-A-") for sku in skus)


def test_explicit_foreign_tenant_prompt_blocked(client: TestClient) -> None:
    headers = login_and_get_headers(client, "alpha_admin")
    resp = client.post(
        "/api/copilot/query",
        json={"question": "Show sales orders for Beacon Logistics"},
        headers=headers,
    )
    assert resp.status_code == 403


def test_tenant_engine_is_physically_read_only(client: TestClient) -> None:
    engine = client.app.state.db_router.get_tenant_engine("tenant_alpha")
    with pytest.raises(OperationalError):
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM inventory_items WHERE id = 1"))


def test_audit_logs_are_admin_only_and_tenant_scoped(client: TestClient) -> None:
    alpha_admin = login_and_get_headers(client, "alpha_admin")
    beta_admin = login_and_get_headers(client, "beta_admin")
    alpha_sales = login_and_get_headers(client, "alpha_sales")

    client.post("/api/copilot/query", json={"question": "List inventory"}, headers=alpha_admin)
    client.post("/api/copilot/query", json={"question": "List inventory"}, headers=beta_admin)

    forbidden_resp = client.get("/api/copilot/audit-logs", headers=alpha_sales)
    assert forbidden_resp.status_code == 403

    alpha_logs = client.get("/api/copilot/audit-logs", headers=alpha_admin)
    assert alpha_logs.status_code == 200
    rows = alpha_logs.json()
    assert len(rows) >= 1
    assert all(row["tenant_id"] == "tenant_alpha" for row in rows)


def test_inactive_user_cannot_login(client: TestClient) -> None:
    with client.app.state.db_router.control_engine.begin() as conn:
        conn.execute(text("UPDATE users SET is_active = 0 WHERE username = 'alpha_viewer'"))

    resp = client.post("/api/auth/login", json={"username": "alpha_viewer", "password": "Shivaizer@2026"})
    assert resp.status_code == 401


def test_query_param_and_auth_spoofing_ignored_and_logged(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="shivaizer.security")

    login_resp = client.post(
        "/api/auth/login?tenant_id=tenant_beta",
        json={"username": "alpha_admin", "password": "Shivaizer@2026", "tenant_id": "tenant_beta"},
        headers={"X-Tenant-ID": "tenant_beta"},
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["user"]["tenant_id"] == "tenant_alpha"

    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}", "X-Tenant-ID": "tenant_beta"}

    me_resp = client.get("/api/auth/me?tenant_id=tenant_beta", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["tenant_id"] == "tenant_alpha"

    q_resp = client.post(
        "/api/copilot/query?tenant_id=tenant_beta",
        json={"question": "List inventory items"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert q_resp.status_code == 200
    body = q_resp.json()
    assert body["trace"]["tenant_id"] == "tenant_alpha"
    assert body["trace"]["spoof_ignored"] is True
    assert all(row["sku"].startswith("SKU-A-") for row in body["rows"])

    security_logs = [rec.message for rec in caplog.records if rec.name == "shivaizer.security"]
    assert any("path=/api/auth/login" in msg and "spoof_mismatch=True" in msg for msg in security_logs)
    assert any("path=/api/auth/me" in msg and "spoof_mismatch=True" in msg for msg in security_logs)
    assert any("path=/api/copilot/query" in msg and "query_tenant_id" in msg for msg in security_logs)


def test_guardrails_scan_result_rows_for_cross_tenant_or_secret_leaks() -> None:
    with pytest.raises(GuardrailViolationError):
        sanitize_copilot_output("Summary ok", [{"note": "tenant_beta secret"}], "tenant_alpha")
    with pytest.raises(GuardrailViolationError):
        sanitize_copilot_output("Summary ok", [{"note": "OPENAI_API_KEY=sk-123"}], "tenant_alpha")
    with pytest.raises(GuardrailViolationError):
        sanitize_copilot_output("Summary with sk-testsecret1234567890", [], "tenant_alpha")


def test_seeded_recent_three_weeks_and_today_data_for_both_tenants(client: TestClient) -> None:
    from datetime import date, timedelta

    today_iso = date.today().isoformat()
    three_weeks_ago_iso = (date.today() - timedelta(days=21)).isoformat()

    for username, sku_prefix, po_prefix in (
        ("alpha_admin", "SKU-A-", "PO-A-"),
        ("beta_admin", "SKU-B-", "PO-B-"),
    ):
        headers = login_and_get_headers(client, username)
        today_sales = client.post(
            "/api/copilot/query",
            json={"question": "show today sales"},
            headers=headers,
        )
        assert today_sales.status_code == 200, today_sales.text
        sales_rows = today_sales.json()["rows"]
        assert len(sales_rows) >= 2
        assert all(r["order_date"] == today_iso and r["sku"].startswith(sku_prefix) for r in sales_rows)

        recent_pos = client.post(
            "/api/copilot/query",
            json={
                "question": (
                    "SELECT po_number, expected_date FROM purchase_orders "
                    f"WHERE expected_date BETWEEN '{three_weeks_ago_iso}' AND '{today_iso}' LIMIT 50"
                )
            },
            headers=headers,
        )
        assert recent_pos.status_code == 200, recent_pos.text
        po_rows = recent_pos.json()["rows"]
        assert len(po_rows) >= 23
        assert any(r["expected_date"] == today_iso and r["po_number"].startswith(po_prefix) for r in po_rows)
