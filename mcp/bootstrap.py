"""Backward-compatible shim re-exporting `cu_mcp.lifecycle` helpers."""

from __future__ import annotations

from pathlib import Path
import sys

MCP_DIR = Path(__file__).resolve().parent
ROOT_DIR = MCP_DIR.parent
CLI_DIR = ROOT_DIR / "cli"
for p in (str(CLI_DIR), str(ROOT_DIR), str(MCP_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from cu_mcp.lifecycle import (  # noqa: E402,F401
    CREATE_NO_WINDOW,
    _ping_daemon,
    ensure_desktop_daemon,
    get_watchdog_path,
    list_live_client_leases,
    register_client_lease,
    resolve_active_state_dir,
    shutdown_if_owned,
    trigger_uac_elevation,
    unregister_client_lease,
)
