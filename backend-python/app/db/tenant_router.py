"""Multi-tenant database router supporting MySQL 8.0 (multi-DB or single-DB) and SQLite."""
from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import sqlglot
from sqlalchemy import Engine, create_engine, event, text
from sqlglot import exp

from app.config import Settings
from app.models import TenantId

_ERP_TABLES: frozenset[str] = frozenset(
    {"vendors", "inventory_items", "sales_orders", "purchase_orders"}
)
_TENANT_TABLE_PREFIXES: dict[TenantId, str] = {
    "tenant_alpha": "alpha_",
    "tenant_beta": "beta_",
}


def rewrite_sql_for_prefixed_tenant(sql: str, tenant_id: TenantId) -> str:
    """Prefix physical ERP table names in a validated MySQL AST for single-DB isolation."""
    prefix = _TENANT_TABLE_PREFIXES.get(tenant_id)
    if prefix is None:
        raise ValueError(f"Unknown tenant_id '{tenant_id}'")

    tree = sqlglot.parse_one(sql, read="mysql")
    is_write_stmt = isinstance(tree, (exp.Insert, exp.Update, exp.Delete))
    cte_names = {
        cte.alias_or_name.lower()
        for cte in tree.find_all(exp.CTE)
        if cte.alias_or_name
    }
    for table in tree.find_all(exp.Table):
        raw_name = (table.name or "").lower()
        if raw_name in cte_names:
            continue
        if table.db or table.catalog:
            db_ref = table.db or table.catalog
            raise ValueError(f"Cross-database table reference '{db_ref}.{raw_name}' is forbidden.")
        for other_tid, other_prefix in _TENANT_TABLE_PREFIXES.items():
            if other_tid != tenant_id and raw_name.startswith(other_prefix):
                raise ValueError(f"Cross-tenant table reference '{raw_name}' is forbidden.")
        if raw_name in _ERP_TABLES and not table.db:
            if not is_write_stmt and not table.alias:
                table.set("alias", exp.TableAlias(this=exp.to_identifier(raw_name)))
            table.set("this", exp.to_identifier(f"{prefix}{raw_name}"))
    return tree.sql(dialect="mysql")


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
        self.tenant_write_engines: dict[TenantId, Engine] = {}
        self._single_db_mysql = False
        self._init_engines()

    def _init_engines(self) -> None:
        if self.settings.db_mode == "mysql":
            if self.settings.is_mysql_single_db():
                self._init_single_db_mysql()
                return

            pw = quote_plus(self.settings.mysql_password or self.settings.mysql_root_password)
            user = quote_plus(self.settings.mysql_user or "root")
            host = self.settings.mysql_host
            port = self.settings.mysql_port
            self.control_engine = create_engine(
                f"mysql+pymysql://{user}:{pw}@{host}:{port}/{self.settings.mysql_control_db}?charset=utf8mb4",
                pool_pre_ping=True,
                pool_recycle=280,
                future=True,
            )
            alpha_pw = quote_plus(self.settings.mysql_alpha_ro_password)
            beta_pw = quote_plus(self.settings.mysql_beta_ro_password)
            self.tenant_engines = {
                "tenant_alpha": create_engine(
                    f"mysql+pymysql://{self.settings.mysql_alpha_ro_user}:{alpha_pw}@{host}:{port}/{self.settings.mysql_alpha_db}?charset=utf8mb4",
                    pool_pre_ping=True,
                    pool_recycle=280,
                    future=True,
                ),
                "tenant_beta": create_engine(
                    f"mysql+pymysql://{self.settings.mysql_beta_ro_user}:{beta_pw}@{host}:{port}/{self.settings.mysql_beta_db}?charset=utf8mb4",
                    pool_pre_ping=True,
                    pool_recycle=280,
                    future=True,
                ),
            }
            self.tenant_write_engines = {
                "tenant_alpha": create_engine(
                    f"mysql+pymysql://{user}:{pw}@{host}:{port}/{self.settings.mysql_alpha_db}?charset=utf8mb4",
                    pool_pre_ping=True,
                    pool_recycle=280,
                    future=True,
                ),
                "tenant_beta": create_engine(
                    f"mysql+pymysql://{user}:{pw}@{host}:{port}/{self.settings.mysql_beta_db}?charset=utf8mb4",
                    pool_pre_ping=True,
                    pool_recycle=280,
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
        self.tenant_write_engines = {
            "tenant_alpha": create_engine(
                f"sqlite:///{alpha_path.as_posix()}",
                connect_args={"check_same_thread": False},
                future=True,
            ),
            "tenant_beta": create_engine(
                f"sqlite:///{beta_path.as_posix()}",
                connect_args={"check_same_thread": False},
                future=True,
            ),
        }

    def _init_single_db_mysql(self) -> None:
        self._single_db_mysql = True
        single_url = self.settings.effective_mysql_single_db_url()
        self.control_engine = create_engine(
            single_url,
            pool_pre_ping=True,
            pool_recycle=280,
            future=True,
        )
        if self.settings.mysql_auto_seed:
            from app.db.mysql_bootstrap import ensure_mysql_single_database

            ensure_mysql_single_database(self.control_engine)

        self.tenant_engines = {
            "tenant_alpha": self._create_ro_mysql_engine(single_url),
            "tenant_beta": self._create_ro_mysql_engine(single_url),
        }
        self.tenant_write_engines = {
            "tenant_alpha": self.control_engine,
            "tenant_beta": self.control_engine,
        }

    @staticmethod
    def _create_ro_mysql_engine(url: str) -> Engine:
        engine = create_engine(
            url,
            pool_pre_ping=True,
            pool_recycle=280,
            future=True,
        )

        @event.listens_for(engine, "connect")
        def _set_readonly_session(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("SET SESSION TRANSACTION READ ONLY")
            finally:
                cursor.close()

        return engine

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
        exec_sql = (
            rewrite_sql_for_prefixed_tenant(sql, tenant_id)
            if self._single_db_mysql
            else sql
        )
        with engine.connect() as conn:
            result = conn.execute(text(exec_sql), params or {})
            columns = list(result.keys())
            rows = _normalize_rows(result.mappings().all())
            return columns, rows

    def execute_tenant_write_query(
        self,
        tenant_id: TenantId,
        sql: str,
        params: dict[str, Any] | None = None,
    ) -> int:
        """Execute a validated write statement (INSERT/UPDATE/DELETE) against the tenant's RW engine."""
        if tenant_id not in self.tenant_write_engines:
            raise ValueError(f"Unknown tenant_id '{tenant_id}'")
        engine = self.tenant_write_engines[tenant_id]
        exec_sql = (
            rewrite_sql_for_prefixed_tenant(sql, tenant_id)
            if self._single_db_mysql
            else sql
        )
        with engine.begin() as conn:
            result = conn.execute(text(exec_sql), params or {})
            return int(result.rowcount or 0)

    def close(self) -> None:
        self.control_engine.dispose()
        for engine in self.tenant_engines.values():
            engine.dispose()
        for engine in self.tenant_write_engines.values():
            engine.dispose()
