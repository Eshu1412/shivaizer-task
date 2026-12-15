"""Application settings loaded from environment / .env files."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, quote_plus, urlencode, urlsplit, urlunsplit

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent

_DEV_JWT_SECRET = "shivaizer-dev-jwt-secret-change-in-production-min-32-bytes-2026"
_DEV_ROOT_PASSWORD = "shivaizer_root_pw"
_DEV_ALPHA_RO_PASSWORD = "alpha_ro_pw_2026"
_DEV_BETA_RO_PASSWORD = "beta_ro_pw_2026"


class Settings(BaseSettings):
    """Runtime configuration for database routing, auth, and AI copilot."""

    model_config = SettingsConfigDict(
        env_file=(str(REPO_ROOT / ".env"), str(BACKEND_ROOT / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: Literal["dev", "prod"] = "dev"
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
    mysql_root_password: str = _DEV_ROOT_PASSWORD
    mysql_control_db: str = "shivaizer_control"
    mysql_alpha_db: str = "shivaizer_tenant_alpha"
    mysql_alpha_ro_user: str = "copilot_ro_alpha"
    mysql_alpha_ro_password: str = _DEV_ALPHA_RO_PASSWORD
    mysql_alpha_rw_user: str = ""
    mysql_alpha_rw_password: str = ""
    mysql_beta_db: str = "shivaizer_tenant_beta"
    mysql_beta_ro_user: str = "copilot_ro_beta"
    mysql_beta_ro_password: str = _DEV_BETA_RO_PASSWORD
    mysql_beta_rw_user: str = ""
    mysql_beta_rw_password: str = ""

    jwt_secret: str = _DEV_JWT_SECRET
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_expiration_minutes: int = 480
    cors_origins: str = "http://localhost:4200,http://127.0.0.1:4200"

    llm_mode: Literal["mock", "openai_compat"] = "mock"
    openai_base_url: str = "https://api.openai.com/v1"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    static_dir: str = ""

    @model_validator(mode="after")
    def _validate_security_settings(self) -> Settings:
        if len(self.jwt_secret.encode("utf-8")) < 32:
            raise ValueError("JWT_SECRET must be at least 32 UTF-8 bytes.")
        if self.app_env == "prod":
            if self.jwt_secret == _DEV_JWT_SECRET:
                raise ValueError("JWT_SECRET must be overridden from development default in APP_ENV=prod.")
            if self.db_mode == "mysql" and not self.mysql_url.strip():
                if (self.mysql_password or self.mysql_root_password) == _DEV_ROOT_PASSWORD:
                    raise ValueError("Default MySQL root password cannot be used in APP_ENV=prod.")
        return self

    def resolved_sqlite_dir(self) -> Path:
        raw = Path(self.sqlite_data_dir)
        return raw.resolve() if raw.is_absolute() else (BACKEND_ROOT / raw).resolve()

    def resolved_static_dir(self) -> Path | None:
        raw_str = self.static_dir.strip()
        if not raw_str:
            return None
        raw = Path(raw_str)
        return raw.resolve() if raw.is_absolute() else (BACKEND_ROOT / raw).resolve()

    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    def is_mysql_single_db(self) -> bool:
        return bool(self.mysql_url.strip()) or self.mysql_single_db

    def build_mysql_url(self, db_name: str, user: str | None = None, password: str | None = None) -> str:
        """Build a properly escaped PyMySQL DSN."""
        resolved_user = user or self.mysql_user or "root"
        if password is not None:
            resolved_pw = password
        elif resolved_user == "root":
            resolved_pw = self.mysql_password or self.mysql_root_password
        else:
            resolved_pw = self.mysql_password
        return (
            f"mysql+pymysql://{quote_plus(resolved_user)}:{quote_plus(resolved_pw)}"
            f"@{self.mysql_host}:{self.mysql_port}/{quote_plus(db_name)}?charset=utf8mb4"
        )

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

        return self.build_mysql_url(self.mysql_control_db)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance (clear cache in tests if env mutates)."""
    return Settings()
