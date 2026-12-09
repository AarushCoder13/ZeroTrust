"""Integration tests for Stage (b): FastAPI broker, SQLite WAL, pairing, and /inspect."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from nexus.broker.app import create_app
from nexus.config import NexusPaths
from nexus.security.policy import PolicyDocument, PolicyEngine


def test_health_and_dashboard(tmp_path: Path) -> None:
    paths = NexusPaths.from_root(tmp_path)
    app = create_app(paths)
    client = TestClient(app)

    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["bind"] == "127.0.0.1:8765"
    assert data["sqlite_journal_mode"].lower() == "wal"
    assert data["audit_valid"] is True

    dash = client.get("/")
    assert dash.status_code == 200
    assert "NEXUS Local Monitor" in dash.text
    assert "Unavailable" in dash.text


def test_pkce_pairing_and_scoped_browser_ingest(tmp_path: Path) -> None:
    paths = NexusPaths.from_root(tmp_path)
    app = create_app(paths)
    client = TestClient(app)

    verifier = "super_secret_pkce_verifier_1234567890"
    challenge = hashlib.sha256(verifier.encode("utf-8")).hexdigest()

    start = client.post(
        "/api/v1/pair/start",
        json={
            "device_name": "Brave Windows",
            "device_type": "browser",
            "verifier_challenge": challenge,
        },
    )
    assert start.status_code == 200
    pid = start.json()["pairing_id"]

    # Cannot exchange before approval
    early = client.post("/api/v1/pair/exchange", json={"pairing_id": pid, "verifier": verifier})
    assert early.status_code == 403

    # Approve locally
    appr = client.post(f"/api/v1/pair/approve/{pid}")
    assert appr.status_code == 200
    assert appr.json()["status"] == "approved"

    # Wrong verifier fails
    bad = client.post("/api/v1/pair/exchange", json={"pairing_id": pid, "verifier": "wrong_verifier_1234567890"})
    assert bad.status_code == 403

    # Valid exchange succeeds once
    ex = client.post("/api/v1/pair/exchange", json={"pairing_id": pid, "verifier": verifier})
    assert ex.status_code == 200
    token = ex.json()["token"]
    assert ex.json()["scope"] == "browser:ingest"

    # Replay exchange fails (single-use)
    replay = client.post("/api/v1/pair/exchange", json={"pairing_id": pid, "verifier": verifier})
    assert replay.status_code == 403

    # Browser event with forbidden prompt key is rejected
    bad_evt = client.post(
        "/api/v1/events/browser",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "platform": "ChatGPT",
            "origin": "https://chatgpt.com",
            "event_type": "page_detected",
            "capability_mode": "platform_detection",
            "metadata": {"prompt": "secret user prompt"},
        },
    )
    assert bad_evt.status_code == 400

    # Metadata-only browser event succeeds
    ok_evt = client.post(
        "/api/v1/events/browser",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "platform": "ChatGPT",
            "origin": "https://chatgpt.com",
            "event_type": "page_detected",
            "capability_mode": "platform_detection",
            "metadata": {"tab_active": True},
        },
    )
    assert ok_evt.status_code == 200
    assert ok_evt.json()["accepted"] is True


def test_agent_register_and_inspect_pipeline(tmp_path: Path) -> None:
    paths = NexusPaths.from_root(tmp_path)
    doc = PolicyDocument.from_dict(
        {
            "version": 1,
            "default_action": "deny",
            "agents": {
                "sdk-agent-1": {
                    "enabled": True,
                    "allowed_tools": ["read_doc", "web_fetch"],
                    "denied_tools": ["exec_shell"],
                    "max_classification": "INTERNAL",
                    "token_budget": 1000,
                }
            },
        }
    )
    PolicyEngine(doc).save_yaml_file(paths.policy_path)

    app = create_app(paths)
    client = TestClient(app)

    reg = client.post("/api/v1/agents/register", json={"agent_id": "sdk-agent-1", "name": "SDK Agent 1"})
    assert reg.status_code == 200
    agent_token = reg.json()["token"]

    # Allowed tool without token usage reported -> token_status stays unavailable
    r1 = client.post(
        "/api/v1/inspect",
        headers={"Authorization": f"Bearer {agent_token}"},
        json={"tool_name": "read_doc", "sink": "tool_call", "payload_text": "hello"},
    )
    assert r1.status_code == 200
    j1 = r1.json()
    assert j1["allowed"] is True
    assert j1["token_status"]["status"] == "unavailable"
    assert j1["token_status"]["total_tokens"] is None

    # Secret in payload -> RESTRICTED -> denied by policy + taint guard
    r2 = client.post(
        "/api/v1/inspect",
        headers={"Authorization": f"Bearer {agent_token}"},
        json={
            "tool_name": "web_fetch",
            "sink": "external_http",
            "payload_text": "AKIA1234567890ABCDEF",
            "prompt_tokens": 120,
            "completion_tokens": 30,
            "model": "gpt-4o-mini",
        },
    )
    assert r2.status_code == 200
    j2 = r2.json()
    assert j2["allowed"] is False
    assert j2["classification"]["level"] == "RESTRICTED"
    assert j2["token_status"]["status"] == "reported"
    assert j2["token_status"]["total_tokens"] == 150


def test_legacy_agents_table_migration(tmp_path: Path) -> None:
    import sqlite3
    from nexus.storage.sqlite_store import SQLiteStore

    db_path = tmp_path / "monitoring.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE agents (
            agent_id TEXT PRIMARY KEY,
            agent_name TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            registered_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO agents (agent_id, agent_name, token_hash, status, registered_at) VALUES (?, ?, ?, 'active', ?)",
        ("legacy-1", "Legacy Agent", "abc", "2026-01-01T00:00:00Z"),
    )
    conn.commit()
    conn.close()

    store = SQLiteStore(db_path)
    try:
        agents = store.list_agents()
        assert len(agents) == 1
        assert agents[0]["agent_id"] == "legacy-1"
        assert agents[0]["name"] == "Legacy Agent"
        assert agents[0]["created_at"] == "2026-01-01T00:00:00Z"
        tok = store.register_agent("new-agent", "New Agent")
        assert tok.startswith("nxa_")
    finally:
        store.close()


def test_external_db_normalization_and_status(tmp_path: Path) -> None:
    import pytest
    from nexus.storage.external_db import mask_dsn, normalize_external_dsn

    dsn_pg, dialect_pg = normalize_external_dsn("postgresql://user:secretpass@localhost:5432/nexus")
    assert dialect_pg == "postgresql"
    assert dsn_pg.startswith("postgresql+psycopg://")
    assert "secretpass" not in mask_dsn(dsn_pg)
    assert ":***@localhost" in mask_dsn(dsn_pg)

    dsn_my, dialect_my = normalize_external_dsn("mysql://user:pw@127.0.0.1:3306/nexus")
    assert dialect_my == "mysql"
    assert dsn_my.startswith("mysql+pymysql://")

    with pytest.raises(ValueError):
        normalize_external_dsn("sqlite:///evil.db")

    paths = NexusPaths.from_root(tmp_path)
    app = create_app(paths)
    client = TestClient(app)
    st = client.get("/api/v1/database/status")
    assert st.status_code == 200
    assert st.json()["configured"] is False


