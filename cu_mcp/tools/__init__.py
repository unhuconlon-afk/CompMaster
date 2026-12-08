"""MCP Tool definitions organized by domain."""

from __future__ import annotations

from cu_mcp.registry import McpRegistry
from cu_mcp.tools.actions import register as register_actions
from cu_mcp.tools.core import register as register_core
from cu_mcp.tools.isolation import register as register_isolation
from cu_mcp.tools.skills import register as register_skills
from cu_mcp.tools.vision import register as register_vision


def register_all_tools(registry: McpRegistry) -> None:
    register_core(registry)
    register_actions(registry)
    register_vision(registry)
    register_skills(registry)
    register_isolation(registry)
