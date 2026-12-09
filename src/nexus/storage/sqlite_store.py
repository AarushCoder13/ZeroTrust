"""SQLite WAL-mode local monitoring store for NEXUS."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def hash_token(token: str) -> str:
    """Return SHA-256 hex digest of a bearer token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).isoformat()


class SQLiteStore:
    """Thread-safe SQLite WAL store for local NEXUS monitoring and pairing."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA busy_timeout=30000;")
            mode_row = cur.execute("PRAGMA journal_mode;").fetchone()
            if not mode_row or str(mode_row[0]).lower() != "wal":
                cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS device_pairings (
                    pairing_id TEXT PRIMARY KEY,
                    device_name TEXT NOT NULL,
                    device_type TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    verifier_challenge TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    exchanged_at TEXT
                );

                CREATE TABLE IF NOT EXISTS paired_devices (
                    device_id TEXT PRIMARY KEY,
                    device_name TEXT NOT NULL,
                    device_type TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    category TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    capability_mode TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS token_usage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    model TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL,
                    completion_tokens INTEGER NOT NULL,
                    total_tokens INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ollama_models (
                    model_name TEXT PRIMARY KEY,
                    size_bytes INTEGER,
                    size_vram_bytes INTEGER,
                    parameter_size TEXT,
                    quantization_level TEXT,
                    expires_at TEXT,
                    last_seen_at TEXT NOT NULL
                );
                """
            )
            self._ensure_columns(
                cur,
                "agents",
                {
                    "name": "TEXT NOT NULL DEFAULT ''",
                    "created_at": "TEXT NOT NULL DEFAULT ''",
                    "revoked_at": "TEXT",
                },
            )
            agent_cols = {r[1] for r in cur.execute("PRAGMA table_info(agents)").fetchall()}
            if "agent_name" in agent_cols:
                cur.execute("UPDATE agents SET name = agent_name WHERE name = ''")
            if "registered_at" in agent_cols:
                cur.execute("UPDATE agents SET created_at = registered_at WHERE created_at = ''")
            canonical_cols = {"agent_id", "name", "token_hash", "status", "created_at", "revoked_at"}
            if agent_cols - canonical_cols:
                cur.execute("PRAGMA foreign_keys=OFF;")
                cur.executescript(
                    """
                    CREATE TABLE agents_migrated (
                        agent_id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        token_hash TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'active',
                        created_at TEXT NOT NULL,
                        revoked_at TEXT
                    );
                    INSERT INTO agents_migrated (agent_id, name, token_hash, status, created_at, revoked_at)
                    SELECT agent_id, name, token_hash, status, created_at, revoked_at FROM agents;
                    DROP TABLE agents;
                    ALTER TABLE agents_migrated RENAME TO agents;
                    """
                )
                cur.execute("PRAGMA foreign_keys=ON;")
            self._conn.commit()

    @staticmethod
    def _ensure_columns(cur: sqlite3.Cursor, table: str, required: dict[str, str]) -> None:
        existing = {r[1] for r in cur.execute(f"PRAGMA table_info({table})").fetchall()}
        for col_name, col_def in required.items():
            if col_name not in existing:
                cur.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]) if row else ""

    # --- Agents ---

    def register_agent(self, agent_id: str, name: str) -> str:
        """Register or rotate an agent and return its one-time plaintext bearer token."""
        raw_token = f"nxa_{secrets.token_urlsafe(32)}"
        t_hash = hash_token(raw_token)
        now = _utc_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO agents (agent_id, name, token_hash, status, created_at, revoked_at)
                VALUES (?, ?, ?, 'active', ?, NULL)
                ON CONFLICT(agent_id) DO UPDATE SET
                    name = excluded.name,
                    token_hash = excluded.token_hash,
                    status = 'active',
                    revoked_at = NULL
                """,
                (agent_id, name, t_hash, now),
            )
            self._conn.commit()
        return raw_token

    def verify_agent_token(self, token: str) -> dict[str, Any] | None:
        t_hash = hash_token(token)
        with self._lock:
            row = self._conn.execute(
                "SELECT agent_id, name, status, created_at FROM agents WHERE token_hash = ? AND status = 'active' AND revoked_at IS NULL",
                (t_hash,),
            ).fetchone()
            return dict(row) if row else None

    def revoke_agent(self, agent_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET status = 'revoked', revoked_at = ? WHERE agent_id = ? AND revoked_at IS NULL",
                (_utc_iso(), agent_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def list_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT agent_id, name, status, created_at, revoked_at FROM agents ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    # --- PKCE-style Device Pairing ---

    def start_pairing(
        self,
        device_name: str,
        device_type: str,
        verifier_challenge: str,
        ttl_seconds: int = 300,
    ) -> dict[str, Any]:
        pairing_id = f"pair_{secrets.token_urlsafe(16)}"
        scope = "browser:ingest" if device_type == "browser" else "desktop:read"
        now = _utc_now()
        expires = now + timedelta(seconds=ttl_seconds)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO device_pairings (
                    pairing_id, device_name, device_type, scope, verifier_challenge, status, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (pairing_id, device_name, device_type, scope, verifier_challenge, _utc_iso(now), _utc_iso(expires)),
            )
            self._conn.commit()
        return {
            "pairing_id": pairing_id,
            "device_name": device_name,
            "device_type": device_type,
            "scope": scope,
            "status": "pending",
            "expires_at": _utc_iso(expires),
        }

    def get_pairing(self, pairing_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM device_pairings WHERE pairing_id = ?",
                (pairing_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            if d["status"] in ("pending", "approved") and datetime.fromisoformat(d["expires_at"]) < _utc_now():
                self._conn.execute(
                    "UPDATE device_pairings SET status = 'expired' WHERE pairing_id = ?",
                    (pairing_id,),
                )
                self._conn.commit()
                d["status"] = "expired"
            return d

    def list_pending_pairings(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT pairing_id, device_name, device_type, scope, status, created_at, expires_at FROM device_pairings WHERE status = 'pending' ORDER BY created_at DESC"
            ).fetchall()
            out: list[dict[str, Any]] = []
            now = _utc_now()
            for r in rows:
                d = dict(r)
                if datetime.fromisoformat(d["expires_at"]) >= now:
                    out.append(d)
            return out

    def set_pairing_decision(self, pairing_id: str, approved: bool) -> dict[str, Any] | None:
        p = self.get_pairing(pairing_id)
        if not p or p["status"] != "pending":
            return None
        new_status = "approved" if approved else "denied"
        with self._lock:
            self._conn.execute(
                "UPDATE device_pairings SET status = ? WHERE pairing_id = ?",
                (new_status, pairing_id),
            )
            self._conn.commit()
        p["status"] = new_status
        return p

    def exchange_pairing(self, pairing_id: str, verifier: str) -> dict[str, Any] | None:
        """Verify PKCE verifier against verifier_challenge (single-use) and issue device token."""
        p = self.get_pairing(pairing_id)
        if not p or p["status"] != "approved":
            return None

        computed_challenge = hashlib.sha256(verifier.encode("utf-8")).hexdigest()
        if not secrets.compare_digest(computed_challenge, p["verifier_challenge"]):
            return None

        device_id = f"dev_{secrets.token_urlsafe(12)}"
        raw_token = f"nxd_{secrets.token_urlsafe(32)}"
        t_hash = hash_token(raw_token)
        now = _utc_iso()

        with self._lock:
            cur = self._conn.execute(
                "UPDATE device_pairings SET status = 'exchanged', exchanged_at = ? WHERE pairing_id = ? AND status = 'approved'",
                (now, pairing_id),
            )
            if cur.rowcount != 1:
                self._conn.rollback()
                return None
            self._conn.execute(
                """
                INSERT INTO paired_devices (device_id, device_name, device_type, scope, token_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (device_id, p["device_name"], p["device_type"], p["scope"], t_hash, now),
            )
            self._conn.commit()

        return {
            "device_id": device_id,
            "device_name": p["device_name"],
            "device_type": p["device_type"],
            "scope": p["scope"],
            "token": raw_token,
        }

    def verify_device_token(self, token: str) -> dict[str, Any] | None:
        t_hash = hash_token(token)
        with self._lock:
            row = self._conn.execute(
                "SELECT device_id, device_name, device_type, scope, created_at FROM paired_devices WHERE token_hash = ? AND revoked_at IS NULL",
                (t_hash,),
            ).fetchone()
            return dict(row) if row else None

    def list_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT device_id, device_name, device_type, scope, created_at, revoked_at FROM paired_devices ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def revoke_device(self, device_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE paired_devices SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
                (_utc_iso(), device_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    # --- Events & Telemetry ---

    def record_event(
        self,
        *,
        source: str,
        category: str,
        subject: str,
        capability_mode: str,
        severity: str = "info",
        metadata: dict[str, Any] | None = None,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events (timestamp, source, category, subject, capability_mode, severity, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _utc_iso(),
                    source,
                    category,
                    subject,
                    capability_mode,
                    severity,
                    json.dumps(metadata or {}, sort_keys=True),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_events(self, limit: int = 50, category: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if category:
                rows = self._conn.execute(
                    "SELECT * FROM events WHERE category = ? ORDER BY id DESC LIMIT ?",
                    (category, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["metadata"] = json.loads(d.pop("metadata_json"))
                out.append(d)
            return out

    def record_token_usage(
        self,
        *,
        agent_id: str,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
    ) -> None:
        total = max(0, prompt_tokens) + max(0, completion_tokens)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO token_usage (timestamp, agent_id, model, prompt_tokens, completion_tokens, total_tokens)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (_utc_iso(), agent_id, model, prompt_tokens, completion_tokens, total),
            )
            self._conn.commit()

    def get_token_usage_summary(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT agent_id, model,
                       SUM(prompt_tokens) AS prompt_tokens,
                       SUM(completion_tokens) AS completion_tokens,
                       SUM(total_tokens) AS total_tokens,
                       MAX(timestamp) AS last_reported_at
                FROM token_usage
                GROUP BY agent_id, model
                ORDER BY last_reported_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def replace_ollama_models(self, models: list[dict[str, Any]]) -> None:
        now = _utc_iso()
        with self._lock:
            self._conn.execute("DELETE FROM ollama_models")
            for m in models:
                self._conn.execute(
                    """
                    INSERT INTO ollama_models (
                        model_name, size_bytes, size_vram_bytes, parameter_size, quantization_level, expires_at, last_seen_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        m.get("name") or m.get("model") or "unknown",
                        m.get("size"),
                        m.get("size_vram"),
                        (m.get("details") or {}).get("parameter_size"),
                        (m.get("details") or {}).get("quantization_level"),
                        m.get("expires_at"),
                        now,
                    ),
                )
            self._conn.commit()

    def list_ollama_models(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM ollama_models ORDER BY model_name ASC").fetchall()
            return [dict(r) for r in rows]
