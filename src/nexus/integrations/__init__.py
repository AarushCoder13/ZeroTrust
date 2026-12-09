"""Local AI integrations (Ollama metadata adapter & coding agent hooks) for NEXUS."""

from .hooks import CodingAgentHookManager, handle_hook_event
from .ollama import OllamaAdapter

__all__ = ["CodingAgentHookManager", "OllamaAdapter", "handle_hook_event"]
