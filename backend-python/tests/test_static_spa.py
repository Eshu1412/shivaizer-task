"""Tests for optional SPA static asset serving in unified container mode."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_spa_static_serving_and_api_fallback(tmp_path: Path) -> None:
    static_dir = tmp_path / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    (static_dir / "index.html").write_text("<html><body>Shivaizer SPA</body></html>", encoding="utf-8")
    (static_dir / "app.js").write_text("console.log('ok');", encoding="utf-8")

    outside_file = tmp_path / "secret.txt"
    outside_file.write_text("do-not-leak", encoding="utf-8")

    settings = Settings(
        db_mode="sqlite",
        sqlite_data_dir=str(tmp_path / "sqlite_data"),
        sqlite_auto_seed=True,
        jwt_secret="pytest-shivaizer-secret-key-at-least-32-bytes-long",
        llm_mode="mock",
        static_dir=str(static_dir),
    )
    app = create_app(settings_override=settings)
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        root = client.get("/")
        assert root.status_code == 200
        assert "Shivaizer SPA" in root.text

        asset = client.get("/app.js")
        assert asset.status_code == 200
        assert "console.log('ok')" in asset.text

        spa_route = client.get("/dashboard/overview")
        assert spa_route.status_code == 200
        assert "Shivaizer SPA" in spa_route.text

        missing_api = client.get("/api/does-not-exist")
        assert missing_api.status_code == 404

        traversal = client.get("/../secret.txt")
        assert traversal.status_code == 200
        assert "do-not-leak" not in traversal.text
        assert "Shivaizer SPA" in traversal.text
