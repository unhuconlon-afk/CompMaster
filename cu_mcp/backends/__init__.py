"""OS backend abstractions for Local-First Computer Use MCP."""

from __future__ import annotations

from cu_mcp.backends.base import DesktopBackend
from cu_mcp.backends.windows import WindowsDesktopBackend

__all__ = ["DesktopBackend", "WindowsDesktopBackend"]
