"""Opt-in metadata-only coding agent hook manager (Claude Code, Codex, OpenCode)."""

from __future__ import annotations

import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from nexus.config import BROKER_BASE_URL, NexusPaths
from nexus.security.audit import AuditLog
from nexus.storage.sqlite_store import SQLiteStore

NEXUS_HOOK_MARKER = "NEXUS_MANAGED_HOOK"

_OPENCODE_PLUGIN_JS = """// NEXUS_MANAGED_HOOK - Metadata-only OpenCode lifecycle observer
import { spawnSync } from "node:child_process";

export const NexusMonitorPlugin = async () => {
  const forward = (eventName, extra = {}) => {
    try {
      const payload = JSON.stringify({
        event_name: eventName,
        tool_name: extra.tool_name || null,
        session_id: extra.session_id || null,
        timestamp: new Date().toISOString()
      });
      spawnSync("__NEXUS_EXE__", ["--hook-event", "opencode"], {
        input: payload,
        encoding: "utf-8",
        windowsHide: true,
        timeout: 2000
      });
    } catch {
      // Fail-open on observer transport errors; never block editor
    }
  };

  return {
    "tool.execute.before": async (input) => {
      forward("tool.execute.before", { tool_name: input?.tool || null });
    },
    "session.idle": async () => {
      forward("session.idle");
    }
  };
};
"""


def _backup_file(path: Path) -> Path | None:
    if not path.exists():
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(f"{path.name}.nexus-backup-{stamp}")
    shutil.copy2(path, backup)
    return backup


def _resolve_nexus_command() -> str:
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable))
    return f'"{sys.executable}" -m nexus.main'


class CodingAgentHookManager:
    """Manages opt-in metadata-only hooks with timestamped backups & clean NEXUS-only removal."""

    def __init__(self, home_dir: Path | None = None, nexus_cmd: str | None = None) -> None:
        self.home = home_dir if home_dir is not None else Path.home()
        self.nexus_cmd = nexus_cmd if nexus_cmd is not None else _resolve_nexus_command()

    @property
    def claude_path(self) -> Path:
        return self.home / ".claude" / "settings.json"

    @property
    def codex_path(self) -> Path:
        return self.home / ".codex" / "hooks.json"

    @property
    def opencode_path(self) -> Path:
        return self.home / ".config" / "opencode" / "plugins" / "nexus-monitor.js"

    def status(self) -> dict[str, bool]:
        return {
            "claude": self._is_claude_installed(),
            "codex": self._is_codex_installed(),
            "opencode": self.opencode_path.exists()
            and NEXUS_HOOK_MARKER in self.opencode_path.read_text(encoding="utf-8"),
        }

    def _is_claude_installed(self) -> bool:
        if not self.claude_path.exists():
            return False
        try:
            data = json.loads(self.claude_path.read_text(encoding="utf-8"))
        except Exception:
            return False
        hooks = data.get("hooks") or {}
        for entries in hooks.values():
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict) and entry.get("_nexus_managed") == NEXUS_HOOK_MARKER:
                        return True
        return False

    def _is_codex_installed(self) -> bool:
        if not self.codex_path.exists():
            return False
        try:
            data = json.loads(self.codex_path.read_text(encoding="utf-8"))
        except Exception:
            return False
        hooks = data.get("hooks") or []
        if isinstance(hooks, list):
            return any(isinstance(h, dict) and h.get("_nexus_managed") == NEXUS_HOOK_MARKER for h in hooks)
        return False

    def install_claude(self) -> Path | None:
        backup = _backup_file(self.claude_path)
        self.claude_path.parent.mkdir(parents=True, exist_ok=True)
        data: dict[str, Any] = {}
        if self.claude_path.exists():
            data = json.loads(self.claude_path.read_text(encoding="utf-8") or "{}")
        hooks = data.setdefault("hooks", {})
        cmd = f"{self.nexus_cmd} --hook-event claude"
        for event_name in ("PreToolUse", "PostToolUse", "Stop"):
            arr = hooks.setdefault(event_name, [])
            arr[:] = [e for e in arr if not (isinstance(e, dict) and e.get("_nexus_managed") == NEXUS_HOOK_MARKER)]
            arr.append(
                {
                    "_nexus_managed": NEXUS_HOOK_MARKER,
                    "matcher": "*",
                    "hooks": [{"type": "command", "command": cmd}],
                }
            )
        self.claude_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return backup

    def remove_claude(self) -> Path | None:
        if not self.claude_path.exists():
            return None
        backup = _backup_file(self.claude_path)
        data = json.loads(self.claude_path.read_text(encoding="utf-8") or "{}")
        hooks = data.get("hooks")
        if isinstance(hooks, dict):
            for event_name in list(hooks.keys()):
                if isinstance(hooks[event_name], list):
                    hooks[event_name] = [
                        e
                        for e in hooks[event_name]
                        if not (isinstance(e, dict) and e.get("_nexus_managed") == NEXUS_HOOK_MARKER)
                    ]
                    if not hooks[event_name]:
                        del hooks[event_name]
            if not hooks:
                del data["hooks"]
        self.claude_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return backup

    def install_codex(self) -> Path | None:
        backup = _backup_file(self.codex_path)
        self.codex_path.parent.mkdir(parents=True, exist_ok=True)
        data: dict[str, Any] = {}
        if self.codex_path.exists():
            data = json.loads(self.codex_path.read_text(encoding="utf-8") or "{}")
        hooks = data.setdefault("hooks", [])
        if not isinstance(hooks, list):
            hooks = []
            data["hooks"] = hooks
        hooks[:] = [h for h in hooks if not (isinstance(h, dict) and h.get("_nexus_managed") == NEXUS_HOOK_MARKER)]
        hooks.append(
            {
                "_nexus_managed": NEXUS_HOOK_MARKER,
                "event": "tool_call",
                "command": f"{self.nexus_cmd} --hook-event codex",
            }
        )
        self.codex_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return backup

    def remove_codex(self) -> Path | None:
        if not self.codex_path.exists():
            return None
        backup = _backup_file(self.codex_path)
        data = json.loads(self.codex_path.read_text(encoding="utf-8") or "{}")
        hooks = data.get("hooks")
        if isinstance(hooks, list):
            data["hooks"] = [
                h for h in hooks if not (isinstance(h, dict) and h.get("_nexus_managed") == NEXUS_HOOK_MARKER)
            ]
        self.codex_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return backup

    def install_opencode(self) -> Path | None:
        backup = _backup_file(self.opencode_path)
        self.opencode_path.parent.mkdir(parents=True, exist_ok=True)
        exe_str = str(Path(sys.executable)) if getattr(sys, "frozen", False) else "NEXUS.exe"
        content = _OPENCODE_PLUGIN_JS.replace("__NEXUS_EXE__", exe_str.replace("\\", "\\\\"))
        self.opencode_path.write_text(content, encoding="utf-8")
        return backup

    def remove_opencode(self) -> Path | None:
        if not self.opencode_path.exists():
            return None
        backup = _backup_file(self.opencode_path)
        if NEXUS_HOOK_MARKER in self.opencode_path.read_text(encoding="utf-8"):
            self.opencode_path.unlink()
        return backup


def sanitize_hook_payload(raw_stdin: str) -> dict[str, Any]:
    """Extract strictly allowlisted metadata fields from a coding agent hook payload."""
    try:
        parsed = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except json.JSONDecodeError:
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}

    event_name = str(
        parsed.get("hook_event_name") or parsed.get("event_name") or parsed.get("event") or "hook_invoked"
    )[:80]
    tool_name_raw = parsed.get("tool_name") or parsed.get("tool")
    tool_name = str(tool_name_raw)[:120] if tool_name_raw else None
    session_raw = parsed.get("session_id")
    session_id = str(session_raw)[:120] if session_raw else None
    cwd_raw = parsed.get("cwd")
    cwd_name = Path(str(cwd_raw)).name if cwd_raw else None

    return {
        "event_name": event_name,
        "tool_name": tool_name,
        "session_id": session_id,
        "metadata": {"cwd_name": cwd_name} if cwd_name else {},
    }


def handle_hook_event(
    source: str,
    raw_stdin: str,
    paths: NexusPaths | None = None,
    broker_url: str = BROKER_BASE_URL,
) -> dict[str, Any]:
    """Forward allowlisted hook metadata to local broker or fallback directly to SQLite+Audit."""
    allowlisted = sanitize_hook_payload(raw_stdin)
    payload = {"source": source, **allowlisted}

    try:
        with httpx.Client(timeout=1.5) as client:
            resp = client.post(f"{broker_url}/api/v1/hooks/ingest", json=payload)
            if resp.status_code == 200:
                return {"delivered": "broker", **resp.json()}
    except Exception:
        pass

    resolved = paths or NexusPaths.from_root()
    store = SQLiteStore(resolved.sqlite_path)
    audit = AuditLog(resolved.audit_path)
    try:
        event_id = store.record_event(
            source=f"hook:{source}",
            category=allowlisted["event_name"],
            subject=allowlisted["tool_name"] or source,
            capability_mode="metadata_observation",
            severity="info",
            metadata={"session_id": allowlisted["session_id"], **allowlisted["metadata"]},
        )
        audit.append(
            "hook.event",
            source,
            {
                "event_name": allowlisted["event_name"],
                "tool_name": allowlisted["tool_name"],
                "session_id": allowlisted["session_id"],
            },
        )
        return {"delivered": "sqlite_fallback", "event_id": event_id}
    finally:
        store.close()
