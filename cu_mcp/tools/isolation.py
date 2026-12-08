"""Picture-in-Picture (PiP) isolation MCP tool: cu_pip."""

from __future__ import annotations

from cu_mcp.registry import McpRegistry, ToolSpec


def register(registry: McpRegistry) -> None:
    registry.register_tool(
        ToolSpec(
            name="cu_pip",
            description="Isolate long-running GUI automation inside Picture-in-Picture (PiP) window/job fence.",
            input_schema={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["start", "status", "attach", "detach", "launch", "stop"]},
                    "mode": {"type": "string", "enum": ["job_window_fence", "secondary_desktop"]},
                    "hwnd": {"type": "string"},
                    "app": {"type": "string"},
                    "exe": {"type": "string"},
                    "args": {"type": "array", "items": {"type": "string"}},
                    "kill_apps": {"type": "boolean"},
                },
                "required": ["action"],
            },
            handler=lambda backend, args: backend.pip(args),
            annotations={
                "title": "PiP Workspace Isolation",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": False,
            },
        )
    )
