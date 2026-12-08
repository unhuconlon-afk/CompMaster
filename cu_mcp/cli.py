"""Universal CLI entrypoint for Local-First Computer Use MCP (`cu-mcp` / `python -m cu_mcp`)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import List, Optional

from cu_mcp import __version__, lifecycle
from cu_mcp.control_center import DEFAULT_CONTROL_CENTER_PORT, serve_control_center
from cu_mcp.paths import ROOT_DIR, get_state_dir
from cu_mcp.protocol import McpServer
from cu_mcp.setup_clients import install_clients, run_doctor, uninstall_clients
from cu_mcp.transports import serve_http, serve_stdio

_SUBCOMMANDS = {"serve", "install", "uninstall", "doctor", "register-chrome", "control-center", "dashboard"}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cu-mcp",
        description="Local-First Windows Desktop & Browser Universal MCP Server.",
    )
    parser.add_argument("--version", action="version", version=f"cu-mcp {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the MCP server (default: stdio)")
    p_serve.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=38451)
    p_serve.add_argument("--token", default=None)
    p_serve.add_argument("--state-dir", default=None)
    p_serve.add_argument("--keep-daemon", action="store_true")
    p_serve.add_argument("--client-name", default=None)

    p_inst = sub.add_parser("install", help="Register local-computer-use into installed MCP clients")
    p_inst.add_argument("--clients", default="auto", help="auto | all | comma-separated list (claude-desktop,claude-code,cursor,windsurf,vscode,codex,antigravity)")
    p_inst.add_argument("--dry-run", action="store_true")
    p_inst.add_argument("--unified-state", action="store_true", help="Pin CU_STATE_DIR to shared AppData path across all clients")

    p_uninst = sub.add_parser("uninstall", help="Remove local-computer-use from MCP client configs")
    p_uninst.add_argument("--clients", default="auto")
    p_uninst.add_argument("--dry-run", action="store_true")

    sub.add_parser("doctor", help="Inspect runtime binaries, state dir, Chrome bridge & MCP clients")

    p_chrome = sub.add_parser("register-chrome", help="Register Chrome Native Messaging host for Chrome MV3 extension")
    p_chrome.add_argument("--extension-id", required=True)
    p_chrome.add_argument("--state-dir", default=None)
    p_chrome.add_argument("--dry-run", action="store_true")

    p_cc = sub.add_parser("control-center", help="Run the localhost Control Center web server")
    p_cc.add_argument("--state-dir", default=None)
    p_cc.add_argument("--port", type=int, default=DEFAULT_CONTROL_CENTER_PORT)
    p_cc.add_argument("--no-tray", action="store_true")

    p_dash = sub.add_parser("dashboard", help="Launch Control Center + System Tray and open in browser")
    p_dash.add_argument("--state-dir", default=None)
    p_dash.add_argument("--no-tray", action="store_true")
    p_dash.add_argument("--no-open", action="store_true")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Default to `serve` when called bare (e.g. `cu-mcp` or `python -m cu_mcp` from stdio hosts)
    if not raw_argv or (raw_argv[0].startswith("-") and raw_argv[0] not in ("-h", "--help", "--version")):
        raw_argv = ["serve", *raw_argv]
    elif raw_argv[0] not in _SUBCOMMANDS and raw_argv[0] not in ("-h", "--help", "--version"):
        # Unknown token -> let argparse show crisp help/error
        pass

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    if args.command == "serve":
        if args.state_dir:
            os.environ["CU_STATE_DIR"] = str(Path(args.state_dir))
        sd = get_state_dir(args.state_dir)
        server = McpServer()
        if args.transport == "http":
            return serve_http(
                server,
                state_dir=sd,
                host=args.host,
                port=args.port,
                token=args.token,
                keep_daemon=bool(args.keep_daemon),
            )
        return serve_stdio(
            server,
            state_dir=sd,
            keep_daemon=bool(args.keep_daemon),
            client_name=args.client_name or "stdio",
        )

    if args.command == "install":
        res = install_clients(
            clients=args.clients,
            dry_run=bool(args.dry_run),
            unified_state=bool(args.unified_state),
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.command == "uninstall":
        res = uninstall_clients(clients=args.clients, dry_run=bool(args.dry_run))
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.command == "doctor":
        rep = run_doctor()
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("ok") else 2

    if args.command == "register-chrome":
        ps_script = ROOT_DIR / "scripts" / "register_chrome_host.ps1"
        sd = str(get_state_dir(args.state_dir))
        cmd = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(ps_script),
            "-ExtensionId",
            args.extension_id,
            "-StateDir",
            sd,
        ]
        if args.dry_run:
            cmd.append("-DryRun")
        rc = subprocess.call(cmd)
        return rc

    if args.command == "control-center":
        sd = get_state_dir(args.state_dir)
        return serve_control_center(sd, port=int(args.port))

    if args.command == "dashboard":
        sd = get_state_dir(args.state_dir)
        meta = lifecycle.ensure_control_center_and_tray(
            sd,
            root_dir=ROOT_DIR,
            open_browser=not bool(args.no_open),
            start_tray=not bool(args.no_tray),
            stay_open=True,
        )
        out = meta or {"ok": False, "status": "CONTROL_CENTER_FAILED", "stateDir": str(sd)}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if out.get("ok") else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
