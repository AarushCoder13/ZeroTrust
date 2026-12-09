"""Tests for Stage (c): Windows DPAPI, hooks, Ollama adapter, and headless Tkinter UI."""

from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path

from nexus.config import NexusPaths
from nexus.desktop.app import NAV_ITEMS, NexusDesktopApp
from nexus.integrations.hooks import CodingAgentHookManager, handle_hook_event, sanitize_hook_payload
from nexus.integrations.ollama import OllamaAdapter
from nexus.platform.dpapi import load_dpapi_json, protect_bytes, save_dpapi_json, unprotect_bytes


def test_windows_dpapi_roundtrip(tmp_path: Path) -> None:
    secret = b"nexus-dpapi-test-secret-payload"
    encrypted = protect_bytes(secret)
    assert encrypted != secret
    assert unprotect_bytes(encrypted) == secret

    dpapi_file = tmp_path / "device.dpapi"
    save_dpapi_json(dpapi_file, {"device_id": "dev_1", "token": "nxd_abc"})
    loaded = load_dpapi_json(dpapi_file)
    assert loaded == {"device_id": "dev_1", "token": "nxd_abc"}


def test_coding_agent_hooks_backup_and_clean_removal(tmp_path: Path) -> None:
    mgr = CodingAgentHookManager(home_dir=tmp_path, nexus_cmd="NEXUS.exe")

    # Pre-existing Claude user hook must be preserved
    mgr.claude_path.parent.mkdir(parents=True, exist_ok=True)
    mgr.claude_path.write_text(
        json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo user"}]}]}}),
        encoding="utf-8",
    )

    backup = mgr.install_claude()
    assert backup is not None and backup.exists()
    assert mgr.status()["claude"] is True

    mgr.remove_claude()
    assert mgr.status()["claude"] is False
    remaining = json.loads(mgr.claude_path.read_text(encoding="utf-8"))
    assert len(remaining["hooks"]["PreToolUse"]) == 1
    assert remaining["hooks"]["PreToolUse"][0]["matcher"] == "Bash"

    # Codex & OpenCode
    mgr.install_codex()
    mgr.install_opencode()
    assert mgr.status()["codex"] is True
    assert mgr.status()["opencode"] is True

    mgr.remove_codex()
    mgr.remove_opencode()
    assert mgr.status()["codex"] is False
    assert mgr.status()["opencode"] is False


def test_hook_payload_sanitization_and_fallback(tmp_path: Path) -> None:
    raw = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "session_id": "sess-123",
            "prompt": "SENSITIVE PROMPT SHOULD BE DROPPED",
            "cwd": "D:\\PROGRAMMING\\ZEROTRUST",
        }
    )
    sanitized = sanitize_hook_payload(raw)
    assert "prompt" not in json.dumps(sanitized)
    assert sanitized["event_name"] == "PreToolUse"
    assert sanitized["tool_name"] == "Read"
    assert sanitized["metadata"]["cwd_name"] == "ZEROTRUST"

    paths = NexusPaths.from_root(tmp_path)
    res = handle_hook_event("claude", raw, paths=paths, broker_url="http://127.0.0.1:59999")
    assert res["delivered"] == "sqlite_fallback"


def test_ollama_offline_graceful() -> None:
    adapter = OllamaAdapter(ps_url="http://127.0.0.1:59998/api/ps", timeout=0.2)
    res = adapter.poll()
    assert res.online is False
    assert res.models == ()


def test_tkinter_desktop_app_headless(tmp_path: Path) -> None:
    paths = NexusPaths.from_root(tmp_path)
    root = tk.Tk()
    root.withdraw()
    app = NexusDesktopApp(root, paths=paths, auto_refresh_ms=0)
    try:
        # Verify all sidebar tabs render cleanly without errors
        for tab in NAV_ITEMS:
            app.select_tab(tab)
            root.update_idletasks()

        # Verify Agents tab uses cards, never ttk.Treeview
        app.select_tab("Agents")
        root.update_idletasks()
        widget_classes = [w.winfo_class() for w in app.content_frame.winfo_children()]
        assert "Treeview" not in widget_classes

        # Verify Overview renders cleanly and shows Unavailable when no token usage is reported
        app.select_tab("Overview")
        root.update_idletasks()
        def collect_labels(widget: tk.Widget) -> list[str]:
            out = [widget.cget("text")] if isinstance(widget, tk.Label) else []
            for child in widget.winfo_children():
                out.extend(collect_labels(child))
            return out
        labels = collect_labels(app.content_frame)
        assert any("Unavailable" in txt for txt in labels)

        # Verify floating mini-dashboard expand/collapse
        app.mini_dashboard._on_enter()
        assert app.mini_dashboard._expanded is True
    finally:
        app.close()
