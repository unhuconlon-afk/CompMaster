"""Unified path & state directory resolution for standalone and plugin MCP modes."""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Optional

CU_MCP_DIR = Path(__file__).resolve().parent
ROOT_DIR = CU_MCP_DIR.parent
CLI_DIR = ROOT_DIR / "cli"


def ensure_sys_paths() -> None:
    # Note: NEVER insert CU_MCP_DIR into sys.path (cu_mcp/cli.py would shadow top-level cli/ package).
    for p in (str(CLI_DIR), str(ROOT_DIR)):
        if p not in sys.path:
            sys.path.insert(0, p)


ensure_sys_paths()


def get_default_standalone_state_dir() -> Path:
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(local_app) / "LocalComputerUse" / "state"
    xdg_data = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg_data) / "local-computer-use" / "state"


def get_state_dir(override: Optional[str | Path] = None) -> Path:
    """Resolve runtime state directory across standalone MCP, plugin, and dev modes.

    Precedence:
      1. Explicit `override` or `CU_STATE_DIR` env var
      2. `PLUGIN_DATA/cu_state` (Antigravity plugin host)
      3. Existing repo/runtime `ROOT_DIR/.cu_state/session.key` (dev/legacy compatibility)
      4. Standalone universal state dir (`%LOCALAPPDATA%\\LocalComputerUse\\state`)
    """
    if override:
        p = Path(override)
    elif os.environ.get("CU_STATE_DIR"):
        p = Path(os.environ["CU_STATE_DIR"])
    elif os.environ.get("PLUGIN_DATA"):
        p = Path(os.environ["PLUGIN_DATA"]) / "cu_state"
    elif (ROOT_DIR / ".cu_state" / "session.key").exists():
        p = ROOT_DIR / ".cu_state"
    else:
        p = get_default_standalone_state_dir()

    p.mkdir(parents=True, exist_ok=True)
    (p / "snapshots").mkdir(parents=True, exist_ok=True)
    return p
