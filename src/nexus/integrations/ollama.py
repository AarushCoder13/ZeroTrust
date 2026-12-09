"""Metadata-only Ollama adapter polling http://127.0.0.1:11434/api/ps."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from nexus.config import OLLAMA_PS_URL
from nexus.storage.sqlite_store import SQLiteStore


@dataclass(frozen=True)
class OllamaPollResult:
    online: bool
    models: tuple[dict[str, Any], ...]
    error: str | None = None


class OllamaAdapter:
    """Polls Ollama /api/ps for loaded-model metadata only (never prompts/responses)."""

    def __init__(self, ps_url: str = OLLAMA_PS_URL, timeout: float = 1.5) -> None:
        self.ps_url = ps_url
        self.timeout = timeout

    def poll(self, store: SQLiteStore | None = None) -> OllamaPollResult:
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.get(self.ps_url)
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            if store is not None:
                store.replace_ollama_models([])
            return OllamaPollResult(online=False, models=(), error=str(exc))

        raw_models = data.get("models") or []
        sanitized: list[dict[str, Any]] = []
        for m in raw_models:
            details = m.get("details") or {}
            sanitized.append(
                {
                    "name": m.get("name"),
                    "model": m.get("model"),
                    "size": m.get("size"),
                    "size_vram": m.get("size_vram"),
                    "expires_at": m.get("expires_at"),
                    "details": {
                        "parameter_size": details.get("parameter_size"),
                        "quantization_level": details.get("quantization_level"),
                    },
                }
            )
        if store is not None:
            store.replace_ollama_models(sanitized)
        return OllamaPollResult(online=True, models=tuple(sanitized))
