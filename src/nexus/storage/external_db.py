"""External PostgreSQL / MySQL database connector & sync adapter using SQLAlchemy + Windows DPAPI."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from nexus.platform.dpapi import load_dpapi_json, save_dpapi_json
from nexus.storage.sqlite_store import SQLiteStore


def normalize_external_dsn(raw_dsn: str) -> tuple[str, str]:
    """Normalize PostgreSQL/MySQL URL to SQLAlchemy driver DSN and return (dsn, dialect)."""
    dsn = raw_dsn.strip()
    if dsn.startswith("postgres://"):
        dsn = "postgresql+psycopg://" + dsn[len("postgres://") :]
    elif dsn.startswith("postgresql://"):
        dsn = "postgresql+psycopg://" + dsn[len("postgresql://") :]
    elif dsn.startswith("mysql://"):
        dsn = "mysql+pymysql://" + dsn[len("mysql://") :]

    if dsn.startswith("postgresql+psycopg://"):
        return dsn, "postgresql"
    if dsn.startswith("mysql+pymysql://"):
        return dsn, "mysql"
    raise ValueError("Unsupported database URL. Use postgresql://... or mysql://...")


def mask_dsn(raw_dsn: str) -> str:
    """Return DSN with password masked for safe UI/API display."""
    try:
        parsed = urlparse(raw_dsn)
        if parsed.password:
            netloc = parsed.netloc.replace(f":{parsed.password}@", ":***@")
            return urlunparse(parsed._replace(netloc=netloc))
        return raw_dsn
    except Exception:
        return "***"


@dataclass(frozen=True)
class ExternalDbTestResult:
    ok: bool
    dialect: str
    server_version: str | None = None
    error: str | None = None


class ExternalDatabaseManager:
    """Manages DPAPI-encrypted external PostgreSQL/MySQL connection and sync from SQLite."""

    def __init__(self, dpapi_path: Path) -> None:
        self.dpapi_path = dpapi_path
        self.last_error: str | None = None
        self.last_synced_at: str | None = None

    def _load_config(self) -> dict[str, Any] | None:
        if not self.dpapi_path.exists():
            return None
        try:
            return load_dpapi_json(self.dpapi_path)
        except Exception as exc:
            self.last_error = f"DPAPI load error: {exc}"
            return None

    def get_status(self) -> dict[str, Any]:
        cfg = self._load_config()
        if not cfg or not cfg.get("enabled"):
            return {
                "configured": False,
                "enabled": False,
                "dialect": None,
                "masked_dsn": None,
                "last_error": self.last_error,
                "last_synced_at": self.last_synced_at,
            }
        return {
            "configured": True,
            "enabled": True,
            "dialect": cfg.get("dialect"),
            "masked_dsn": mask_dsn(str(cfg.get("dsn", ""))),
            "last_error": self.last_error,
            "last_synced_at": self.last_synced_at,
        }

    def _create_engine(self, dsn: str) -> Engine:
        return create_engine(dsn, pool_pre_ping=True, connect_args={"connect_timeout": 5})

    def test_connection(self, raw_dsn: str) -> ExternalDbTestResult:
        try:
            dsn, dialect = normalize_external_dsn(raw_dsn)
            engine = self._create_engine(dsn)
            try:
                with engine.connect() as conn:
                    ver_query = "SELECT version()" if dialect == "postgresql" else "SELECT VERSION()"
                    ver = str(conn.execute(text(ver_query)).scalar() or "")
                return ExternalDbTestResult(ok=True, dialect=dialect, server_version=ver[:120])
            finally:
                engine.dispose()
        except Exception as exc:
            return ExternalDbTestResult(ok=False, dialect="unknown", error=str(exc))

    def init_schema(self, dsn: str, dialect: str) -> None:
        engine = self._create_engine(dsn)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        """
                        CREATE TABLE IF NOT EXISTS nexus_agents (
                            agent_id VARCHAR(128) PRIMARY KEY,
                            name VARCHAR(255) NOT NULL,
                            status VARCHAR(32) NOT NULL,
                            created_at VARCHAR(64) NOT NULL,
                            revoked_at VARCHAR(64)
                        )
                        """
                    )
                )
                id_col = "id INTEGER PRIMARY KEY" if dialect == "postgresql" else "id INT PRIMARY KEY"
                conn.execute(
                    text(
                        f"""
                        CREATE TABLE IF NOT EXISTS nexus_events (
                            {id_col},
                            timestamp VARCHAR(64) NOT NULL,
                            source VARCHAR(128) NOT NULL,
                            category VARCHAR(128) NOT NULL,
                            subject VARCHAR(255) NOT NULL,
                            capability_mode VARCHAR(64) NOT NULL,
                            severity VARCHAR(32) NOT NULL
                        )
                        """
                    )
                )
                conn.execute(
                    text(
                        """
                        CREATE TABLE IF NOT EXISTS nexus_ollama_models (
                            model_name VARCHAR(255) PRIMARY KEY,
                            parameter_size VARCHAR(64),
                            quantization_level VARCHAR(64),
                            last_seen_at VARCHAR(64) NOT NULL
                        )
                        """
                    )
                )
        finally:
            engine.dispose()

    def configure(self, raw_dsn: str) -> ExternalDbTestResult:
        dsn, dialect = normalize_external_dsn(raw_dsn)
        test_res = self.test_connection(dsn)
        if not test_res.ok:
            self.last_error = test_res.error
            return test_res
        self.init_schema(dsn, dialect)
        save_dpapi_json(
            self.dpapi_path,
            {"enabled": True, "dialect": dialect, "dsn": dsn},
            description="NEXUS External Database",
        )
        self.last_error = None
        return test_res

    def disable(self) -> None:
        if self.dpapi_path.exists():
            self.dpapi_path.unlink()
        self.last_error = None

    def sync_from_sqlite(self, store: SQLiteStore) -> dict[str, Any]:
        cfg = self._load_config()
        if not cfg or not cfg.get("enabled"):
            return {"synced": False, "reason": "not_configured"}

        dsn = str(cfg["dsn"])
        dialect = str(cfg["dialect"])
        try:
            self.init_schema(dsn, dialect)
            engine = self._create_engine(dsn)
            try:
                agents = store.list_agents()
                events = store.list_events(limit=100)
                models = store.list_ollama_models()

                with engine.begin() as conn:
                    for a in agents:
                        conn.execute(text("DELETE FROM nexus_agents WHERE agent_id = :id"), {"id": a["agent_id"]})
                        conn.execute(
                            text(
                                "INSERT INTO nexus_agents (agent_id, name, status, created_at, revoked_at) "
                                "VALUES (:agent_id, :name, :status, :created_at, :revoked_at)"
                            ),
                            a,
                        )
                    for e in events:
                        exists = conn.execute(
                            text("SELECT 1 FROM nexus_events WHERE id = :id"),
                            {"id": e["id"]},
                        ).fetchone()
                        if not exists:
                            conn.execute(
                                text(
                                    "INSERT INTO nexus_events (id, timestamp, source, category, subject, capability_mode, severity) "
                                    "VALUES (:id, :timestamp, :source, :category, :subject, :capability_mode, :severity)"
                                ),
                                {
                                    "id": e["id"],
                                    "timestamp": e["timestamp"],
                                    "source": e["source"],
                                    "category": e["category"],
                                    "subject": e["subject"],
                                    "capability_mode": e["capability_mode"],
                                    "severity": e["severity"],
                                },
                            )
                    conn.execute(text("DELETE FROM nexus_ollama_models"))
                    for m in models:
                        conn.execute(
                            text(
                                "INSERT INTO nexus_ollama_models (model_name, parameter_size, quantization_level, last_seen_at) "
                                "VALUES (:model_name, :parameter_size, :quantization_level, :last_seen_at)"
                            ),
                            {
                                "model_name": m["model_name"],
                                "parameter_size": m.get("parameter_size"),
                                "quantization_level": m.get("quantization_level"),
                                "last_seen_at": m["last_seen_at"],
                            },
                        )
                self.last_error = None
                self.last_synced_at = datetime.now(timezone.utc).isoformat()
                return {
                    "synced": True,
                    "dialect": dialect,
                    "agents": len(agents),
                    "events": len(events),
                    "models": len(models),
                    "synced_at": self.last_synced_at,
                }
            finally:
                engine.dispose()
        except Exception as exc:
            self.last_error = str(exc)
            return {"synced": False, "error": str(exc)}
