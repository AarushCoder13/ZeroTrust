"""Configuration and local Windows storage paths for NEXUS."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BROKER_HOST = "127.0.0.1"
BROKER_PORT = 8765
BROKER_BASE_URL = f"http://{BROKER_HOST}:{BROKER_PORT}"
OLLAMA_PS_URL = "http://127.0.0.1:11434/api/ps"


def get_data_dir() -> Path:
    """Return the persistent local data directory (%LOCALAPPDATA%\\NEXUS)."""
    override = os.environ.get("NEXUS_DATA_DIR")
    if override:
        base = Path(override)
    else:
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            base = Path(local_app_data) / "NEXUS"
        else:
            base = Path.home() / ".nexus"
    base.mkdir(parents=True, exist_ok=True)
    return base


@dataclass(frozen=True)
class NexusPaths:
    """Resolved paths inside %LOCALAPPDATA%\\NEXUS."""

    root: Path
    sqlite_path: Path
    audit_path: Path
    policy_path: Path
    credentials_dir: Path

    @classmethod
    def from_root(cls, root: Path | None = None) -> "NexusPaths":
        resolved = root if root is not None else get_data_dir()
        resolved.mkdir(parents=True, exist_ok=True)
        creds = resolved / "credentials"
        creds.mkdir(parents=True, exist_ok=True)
        return cls(
            root=resolved,
            sqlite_path=resolved / "monitoring.sqlite3",
            audit_path=resolved / "audit.jsonl",
            policy_path=resolved / "policy.yaml",
            credentials_dir=creds,
        )
