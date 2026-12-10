"""Shared pytest fixtures spinning up isolated temporary SQLite databases."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        db_mode="sqlite",
        sqlite_data_dir=str(tmp_path / "sqlite_data"),
        sqlite_auto_seed=True,
        jwt_secret="pytest-shivaizer-secret-key-at-least-32-bytes-long",
        llm_mode="mock",
    )


@pytest.fixture()
def client(test_settings: Settings):
    app = create_app(settings_override=test_settings)
    with TestClient(app) as test_client:
        yield test_client


def login_and_get_headers(
    client: TestClient, username: str, password: str = "Shivaizer@2026"
) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
