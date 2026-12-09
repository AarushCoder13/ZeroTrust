"""Windows platform utilities for NEXUS."""

from .dpapi import load_dpapi_json, protect_bytes, save_dpapi_json, unprotect_bytes

__all__ = ["load_dpapi_json", "protect_bytes", "save_dpapi_json", "unprotect_bytes"]
