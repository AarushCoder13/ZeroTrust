"""Local loopback FastAPI broker for NEXUS."""

from .app import create_app

__all__ = ["create_app"]
