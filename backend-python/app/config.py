"""Application settings loaded from environment / .env files."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, quote_plus, urlencode, urlsplit, urlunsplit

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent


class Settings(BaseSettings):
    """Runtime configuration for database routing, auth, and AI copilot."""

    model_config = SettingsConfigDict(
        env_file=(str(REPO_ROOT / ".env"), str(BACKEND_ROOT / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    db_mode: Literal["sqlite", "mysql"] = "sqlite"
    sqlite_data_dir: str = "./data"
    sqlite_auto_seed: bool = True

    mysql_url: str = ""
    mysql_single_db: bool = False
    mysql_auto_seed: bool = True
    mysql_host: str = "localhost"
    mysql_port: int = 3306
    mysql_user: str = "root"
    mysql_password: str = ""
    mysql_root_password: str = "shivaizer_root_pw"
    mysql_control_db: str = "shivaizer_control"
    mysql_alpha_db: str = "shivaizer_tenant_alpha"
    mysql_alpha_ro_user: str = "copilot_ro_alpha"
    mysql_alpha_ro_password: str = "alpha_ro_pw_2026"
    mysql_beta_db: str = "shivaizer_tenant_beta"
    mysql_beta_ro_user: str = "copilot_ro_beta"
    mysql_beta_ro_password: str = "beta_ro_pw_2026"

    jwt_secret: str = "shivaizer-dev-jwt-secret-change-in-production-min-32-bytes-2026"
    jwt_algorithm: str = "HS256"
    jwt_expiration_minutes: int = 480
    cors_origins: str = "http://localhost:4200,http://127.0.0.1:4200"

    llm_mode: Literal["mock", "openai_compat"] = "mock"
    openai_base_url: str = "https://api.openai.com/v1"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    static_dir: str = ""

    def resolved_sqlite_dir(self) -> Path:
        raw = Path(self.sqlite_data_dir)
        return raw if raw.is_absolute() else (BACKEND_ROOT / raw).resolve()

    def resolved_static_dir(self) -> Path | None:
        raw_str = self.static_dir.strip()
        if not raw_str:
            return None
        raw = Path(raw_str)
        return raw if raw.is_absolute() else (BACKEND_ROOT / raw).resolve()

    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    def is_mysql_single_db(self) -> bool:
        return bool(self.mysql_url.strip()) or self.mysql_single_db

    def effective_mysql_single_db_url(self) -> str:
        raw = self.mysql_url.strip()
        if raw:
            if raw.startswith("mysql://"):
                raw = "mysql+pymysql://" + raw[len("mysql://") :]
            elif not raw.startswith("mysql+pymysql://"):
                raise ValueError("MYSQL_URL must start with mysql:// or mysql+pymysql://")
            parts = urlsplit(raw)
            query_items = dict(parse_qsl(parts.query, keep_blank_values=True))
            query_items.setdefault("charset", "utf8mb4")
            return urlunsplit(
                (parts.scheme, parts.netloc, parts.path, urlencode(query_items), parts.fragment)
            )

        user = quote_plus(self.mysql_user or "root")
        pw = quote_plus(self.mysql_password or self.mysql_root_password)
        return (
            f"mysql+pymysql://{user}:{pw}@{self.mysql_host}:{self.mysql_port}"
            f"/{self.mysql_control_db}?charset=utf8mb4"
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance (clear cache in tests if env mutates)."""
    return Settings()
