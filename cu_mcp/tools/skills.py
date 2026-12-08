"""Compiled deterministic skill MCP tool: cu_skill."""

from __future__ import annotations

from cu_mcp.registry import McpRegistry, ToolSpec


def register(registry: McpRegistry) -> None:
    registry.register_tool(
        ToolSpec(
            name="cu_skill",
            description="List, mine, compile, run, or manage HMAC-signed deterministic zero-token UI skills.",
            input_schema={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "show", "mine", "compile", "run", "delete", "trace_start", "trace_end"]},
                    "skill_id": {"type": "string"},
                    "args": {"type": "array", "items": {}},
                    "app": {"type": "string"},
                    "hwnd": {"type": "string"},
                    "name": {"type": "string"},
                    "desc": {"type": "string"},
                    "trace_ids": {"type": "array", "items": {"type": "string"}},
                    "min_runs": {"type": "integer", "default": 2},
                    "approved": {"type": "boolean"},
                    "require_foreground": {"type": "boolean"},
                },
                "required": ["action"],
            },
            handler=lambda backend, args: backend.skill(args),
            annotations={
                "title": "Zero-Token Compiled Skills",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": True,
            },
        )
    )
