"""Multi-tenant database router supporting MySQL 8.0 and isolated SQLite mode."""
from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

from sqlalchemy import Engine, create_engine, text

from app.config import Settings
from app.models import TenantId


def _normalize_value(value: Any) -> Any:
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def _normalize_rows(rows: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [{k: _normalize_value(v) for k, v in row.items()} for row in rows]


class TenantDatabaseRouter:
    """Manages isolated control-plane and read-only per-tenant SQLAlchemy engines."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.control_engine: Engine
        self.tenant_engines: dict[TenantId, Engine] = {}
        self._init_engines()

    def _init_engines(self) -> None:
        if self.settings.db_mode == "mysql":
            pw = quote_plus(self.settings.mysql_root_password)
            host = self.settings.mysql_host
            port = self.settings.mysql_port
            self.control_engine = create_engine(
                f"mysql+pymysql://root:{pw}@{host}:{port}/{self.settings.mysql_control_db}?charset=utf8mb4",
                pool_pre_ping=True,
                future=True,
            )
            alpha_pw = quote_plus(self.settings.mysql_alpha_ro_password)
            beta_pw = quote_plus(self.settings.mysql_beta_ro_password)
            self.tenant_engines = {
                "tenant_alpha": create_engine(
                    f"mysql+pymysql://{self.settings.mysql_alpha_ro_user}:{alpha_pw}@{host}:{port}/{self.settings.mysql_alpha_db}?charset=utf8mb4",
                    pool_pre_ping=True,
                    future=True,
                ),
                "tenant_beta": create_engine(
                    f"mysql+pymysql://{self.settings.mysql_beta_ro_user}:{beta_pw}@{host}:{port}/{self.settings.mysql_beta_db}?charset=utf8mb4",
                    pool_pre_ping=True,
                    future=True,
                ),
            }
            return

        data_dir = self.settings.resolved_sqlite_dir()
        data_dir.mkdir(parents=True, exist_ok=True)
        control_path = (data_dir / "shivaizer_control.db").resolve()
        alpha_path = (data_dir / "shivaizer_tenant_alpha.db").resolve()
        beta_path = (data_dir / "shivaizer_tenant_beta.db").resolve()

        self.control_engine = create_engine(
            f"sqlite:///{control_path.as_posix()}",
            connect_args={"check_same_thread": False},
            future=True,
        )
        # Ensure DB files exist before opening read-only SQLite URI connections.
        if self.settings.sqlite_auto_seed:
            from app.db.sqlite_bootstrap import ensure_sqlite_databases

            ensure_sqlite_databases(control_path, alpha_path, beta_path)

        self.tenant_engines = {
            "tenant_alpha": self._create_ro_sqlite_engine(alpha_path),
            "tenant_beta": self._create_ro_sqlite_engine(beta_path),
        }

    @staticmethod
    def _create_ro_sqlite_engine(db_path: Path) -> Engine:
        uri = f"file:{db_path.as_posix()}?mode=ro"
        return create_engine(
            "sqlite://",
            creator=lambda u=uri: sqlite3.connect(u, uri=True, check_same_thread=False),
            future=True,
        )

    def get_tenant_engine(self, tenant_id: TenantId) -> Engine:
        """Resolve the isolated read-only engine for an authenticated tenant."""
        if tenant_id not in self.tenant_engines:
            raise ValueError(f"Unknown tenant_id '{tenant_id}'")
        return self.tenant_engines[tenant_id]

    def execute_tenant_readonly_query(
        self,
        tenant_id: TenantId,
        sql: str,
        params: dict[str, Any] | None = None,
    ) -> tuple[list[str], list[dict[str, Any]]]:
        """Execute a validated read-only SELECT against the tenant's isolated engine."""
        engine = self.get_tenant_engine(tenant_id)
        with engine.connect() as conn:
            result = conn.execute(text(sql), params or {})
            columns = list(result.keys())
            rows = _normalize_rows(result.mappings().all())
            return columns, rows

    def close(self) -> None:
        self.control_engine.dispose()
        for engine in self.tenant_engines.values():
            engine.dispose()
