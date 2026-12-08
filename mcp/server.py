"""Backward-compatible Antigravity stdio MCP entrypoint shim delegating to `cu_mcp`."""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any, Callable, Dict, Optional, Tuple

MCP_DIR = Path(__file__).resolve().parent
ROOT_DIR = MCP_DIR.parent
CLI_DIR = ROOT_DIR / "cli"
for p in (str(CLI_DIR), str(ROOT_DIR), str(MCP_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import bootstrap  # noqa: E402
import cu  # noqa: E402
from cu_mcp import SERVER_INFO, SUPPORTED_PROTOCOL_VERSIONS  # noqa: E402
from cu_mcp.backends import WindowsDesktopBackend  # noqa: E402
from cu_mcp.protocol import McpServer, build_default_registry  # noqa: E402
from cu_mcp.transports.stdio import serve_stdio  # noqa: E402


def _ensure_ready(auto_start: bool = True) -> Tuple[Path, Optional[Dict[str, Any]]]:
    base_state = cu.get_state_dir()
    eff_state = bootstrap.resolve_active_state_dir(base_state, ROOT_DIR)
    os.environ["CU_STATE_DIR"] = str(eff_state)
    if not auto_start:
        return eff_state, None
    boot = bootstrap.ensure_desktop_daemon(eff_state, ROOT_DIR)
    if not boot.get("ok"):
        return eff_state, boot
    resolved = Path(boot.get("stateDir") or str(eff_state))
    os.environ["CU_STATE_DIR"] = str(resolved)
    return resolved, None


_REGISTRY = build_default_registry()
_BACKEND = WindowsDesktopBackend(
    root_dir=ROOT_DIR,
    ensure_ready_fn=lambda auto_start=True: _ensure_ready(auto_start),
)
_SERVER = McpServer(backend=_BACKEND, registry=_REGISTRY)
TOOLS = _REGISTRY.list_tools()


def _tool_dispatch_compat() -> Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]]:
    return {
        name: (lambda args, _n=name: _REGISTRY.call_tool(_BACKEND, _n, args))
        for name in _REGISTRY.tool_names()
    }


_TOOL_DISPATCH = _tool_dispatch_compat()


def handle_rpc_request(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    return _SERVER.handle_request(msg)


def main() -> int:
    return serve_stdio(_SERVER, keep_daemon=False, client_name="antigravity")


if __name__ == "__main__":
    sys.exit(main())
