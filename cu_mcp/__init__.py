"""Local-First Hybrid Computer Use — Universal Modular MCP Server (`cu_mcp`)."""

from __future__ import annotations

__version__ = "2.1.0"

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
SERVER_INFO = {"name": "local-computer-use", "version": __version__}

__all__ = [
    "__version__",
    "SERVER_INFO",
    "SUPPORTED_PROTOCOL_VERSIONS",
]
