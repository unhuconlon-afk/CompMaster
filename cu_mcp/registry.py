"""Declarative MCP Registry for Tools (+ Annotations), Resources, Resource Templates & Prompts."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from cu_mcp.paths import ensure_sys_paths

ensure_sys_paths()

from token_telemetry import record_token_event  # noqa: E402


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Callable[[Any, Dict[str, Any]], Tuple[Any, bool]]
    annotations: Dict[str, Any] = field(default_factory=dict)

    def to_mcp_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }
        if self.annotations:
            out["annotations"] = dict(self.annotations)
        return out


@dataclass
class ResourceSpec:
    uri: str
    name: str
    description: str
    mime_type: str
    reader: Callable[[Any, str], Tuple[str, str]]  # returns (text, mime_type)

    def to_mcp_dict(self) -> Dict[str, Any]:
        return {
            "uri": self.uri,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        }


@dataclass
class ResourceTemplateSpec:
    uri_template: str
    name: str
    description: str
    mime_type: str
    pattern: re.Pattern[str]
    reader: Callable[[Any, str, Dict[str, str]], Tuple[str, str]]

    def to_mcp_dict(self) -> Dict[str, Any]:
        return {
            "uriTemplate": self.uri_template,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        }


@dataclass
class PromptSpec:
    name: str
    description: str
    arguments: List[Dict[str, Any]]
    renderer: Callable[[Any, Dict[str, str]], Dict[str, Any]]

    def to_mcp_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "arguments": self.arguments,
        }


def wrap_tool_response(payload: Any, is_error: bool = False) -> Dict[str, Any]:
    if isinstance(payload, str):
        text = payload
    else:
        text = json.dumps(payload, ensure_ascii=False, indent=2)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": bool(is_error),
    }


class McpRegistry:
    """Holds all registered MCP Tools, Resources, Templates, and Prompts."""

    def __init__(self) -> None:
        self._tools: Dict[str, ToolSpec] = {}
        self._resources: Dict[str, ResourceSpec] = {}
        self._resource_templates: List[ResourceTemplateSpec] = []
        self._prompts: Dict[str, PromptSpec] = {}

    def register_tool(self, spec: ToolSpec) -> None:
        self._tools[spec.name] = spec

    def register_resource(self, spec: ResourceSpec) -> None:
        self._resources[spec.uri] = spec

    def register_resource_template(self, spec: ResourceTemplateSpec) -> None:
        self._resource_templates.append(spec)

    def register_prompt(self, spec: PromptSpec) -> None:
        self._prompts[spec.name] = spec

    def list_tools(self) -> List[Dict[str, Any]]:
        return [spec.to_mcp_dict() for spec in self._tools.values()]

    def has_tool(self, name: str) -> bool:
        return name in self._tools

    def tool_names(self) -> List[str]:
        return list(self._tools.keys())

    def call_tool(self, backend: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        spec = self._tools.get(name)
        if spec is None:
            return wrap_tool_response({"ok": False, "status": "UNKNOWN_TOOL", "detail": f"Unknown tool: {name}"}, is_error=True)

        t0 = time.perf_counter()
        payload, is_err = spec.handler(backend, args)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        tool_res = wrap_tool_response(payload, is_error=is_err)

        if name != "cu_metrics":
            try:
                sd, _ = backend.ensure_ready(False)
                content = tool_res.get("content") or []
                resp_text = str(content[0].get("text") or "") if content and isinstance(content[0], dict) else ""
                parsed_res: Optional[Dict[str, Any]] = None
                status = "ERROR" if tool_res.get("isError") else "OK"
                img_dims = None
                if resp_text.startswith("{"):
                    json_candidate = resp_text
                    if "\n<untrusted_ui" in resp_text:
                        json_candidate = resp_text.split("\n<untrusted_ui", 1)[0].strip()
                    try:
                        p = json.loads(json_candidate)
                        if isinstance(p, dict):
                            parsed_res = p
                            if p.get("status"):
                                status = str(p["status"])
                            if name == "cu_crop" and p.get("width") and p.get("height"):
                                img_dims = (int(p["width"]), int(p["height"]))
                    except Exception:
                        pass
                record_token_event(
                    state_dir=Path(sd),
                    source="mcp",
                    tool=name,
                    args_obj=args,
                    response_text=resp_text,
                    ok=not bool(tool_res.get("isError")),
                    status=status,
                    elapsed_ms=elapsed_ms,
                    image_dims=img_dims,
                    result_obj=parsed_res,
                )
            except Exception:
                pass
        return tool_res

    def list_resources(self) -> List[Dict[str, Any]]:
        return [spec.to_mcp_dict() for spec in self._resources.values()]

    def list_resource_templates(self) -> List[Dict[str, Any]]:
        return [spec.to_mcp_dict() for spec in self._resource_templates]

    def read_resource(self, backend: Any, uri: str) -> Optional[Dict[str, Any]]:
        spec = self._resources.get(uri)
        if spec is not None:
            text, mime = spec.reader(backend, uri)
            return {"contents": [{"uri": uri, "mimeType": mime, "text": text}]}

        for tmpl in self._resource_templates:
            m = tmpl.pattern.match(uri)
            if m:
                text, mime = tmpl.reader(backend, uri, m.groupdict())
                return {"contents": [{"uri": uri, "mimeType": mime, "text": text}]}
        return None

    def list_prompts(self) -> List[Dict[str, Any]]:
        return [spec.to_mcp_dict() for spec in self._prompts.values()]

    def get_prompt(self, backend: Any, name: str, arguments: Dict[str, str]) -> Optional[Dict[str, Any]]:
        spec = self._prompts.get(name)
        if spec is None:
            return None
        return spec.renderer(backend, arguments)
