"""Auto-discover & configure universal MCP clients (Claude, Cursor, Windsurf, VS Code, Codex, Antigravity)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from cu_mcp import __version__, lifecycle
from cu_mcp.paths import ROOT_DIR, get_default_standalone_state_dir, get_state_dir

SERVER_KEY = "local-computer-use"
ALL_CLIENT_NAMES = (
    "claude-desktop",
    "claude-code",
    "cursor",
    "windsurf",
    "vscode",
    "codex",
    "antigravity",
)


def default_client_paths(home: Optional[Path] = None) -> Dict[str, Path]:
    h = home or Path.home()
    appdata = Path(os.environ.get("APPDATA") or (h / "AppData" / "Roaming"))
    if os.name == "nt":
        return {
            "claude-desktop": appdata / "Claude" / "claude_desktop_config.json",
            "claude-code": h / ".claude.json",
            "cursor": h / ".cursor" / "mcp.json",
            "windsurf": h / ".codeium" / "windsurf" / "mcp_config.json",
            "vscode": appdata / "Code" / "User" / "mcp.json",
            "codex": h / ".codex" / "config.toml",
            "antigravity": h / ".gemini" / "config" / "plugins" / "local-computer-use" / "mcp_config.json",
        }
    return {
        "claude-desktop": h / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        "claude-code": h / ".claude.json",
        "cursor": h / ".cursor" / "mcp.json",
        "windsurf": h / ".codeium" / "windsurf" / "mcp_config.json",
        "vscode": h / ".config" / "Code" / "User" / "mcp.json",
        "codex": h / ".codex" / "config.toml",
        "antigravity": h / ".gemini" / "config" / "plugins" / "local-computer-use" / "mcp_config.json",
    }


def detect_installed_clients(paths: Optional[Dict[str, Path]] = None) -> List[str]:
    cfg_map = paths or default_client_paths()
    found: List[str] = []
    for name in ALL_CLIENT_NAMES:
        p = cfg_map.get(name)
        if p is not None and (p.exists() or p.parent.exists()):
            found.append(name)
    if not found:
        found = ["claude-desktop", "cursor", "vscode"]
    return found


def build_mcp_entry(
    client_name: str,
    python_exe: Optional[str] = None,
    root_dir: Path = ROOT_DIR,
    unified_state: bool = False,
) -> Dict[str, Any]:
    py = python_exe or sys.executable or "python"
    env: Dict[str, str] = {
        "PYTHONPATH": str(root_dir),
        "PYTHONUNBUFFERED": "1",
        "PYTHONUTF8": "1",
    }
    if unified_state:
        env["CU_STATE_DIR"] = str(get_default_standalone_state_dir())

    entry: Dict[str, Any] = {
        "command": py,
        "args": ["-m", "cu_mcp", "serve"],
        "env": env,
    }
    if client_name == "vscode":
        entry["type"] = "stdio"
    return entry


def _backup_file(path: Path) -> Optional[Path]:
    if not path.exists():
        return None
    stamp = time.strftime("%Y%m%d_%H%M%S")
    bak = path.with_name(f"{path.name}.bak.{stamp}")
    shutil.copy2(path, bak)
    return bak


def _upsert_json_config(path: Path, root_key: str, server_key: str, entry: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    if path.exists():
        raw = path.read_text(encoding="utf-8-sig").strip()
        if raw:
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError(f"Expected JSON object in {path}")
    servers = data.get(root_key)
    if not isinstance(servers, dict):
        servers = {}
        data[root_key] = servers
    servers[server_key] = entry

    bak_path = None
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        bak_path = _backup_file(path)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"configPath": str(path), "backupPath": str(bak_path) if bak_path else None, "format": "json"}


def _remove_json_config(path: Path, root_key: str, server_key: str, dry_run: bool) -> Dict[str, Any]:
    if not path.exists():
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    raw = path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    data = json.loads(raw)
    servers = data.get(root_key) if isinstance(data, dict) else None
    if not isinstance(servers, dict) or server_key not in servers:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    if not dry_run:
        _backup_file(path)
        servers.pop(server_key, None)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"configPath": str(path), "status": "REMOVED" if not dry_run else "WOULD_REMOVE"}


def _format_toml_block(server_key: str, entry: Dict[str, Any]) -> str:
    py = json.dumps(entry["command"])
    args = ", ".join(json.dumps(a) for a in entry["args"])
    lines = [
        f"[mcp_servers.{server_key}]",
        f"command = {py}",
        f"args = [{args}]",
        "",
        f"[mcp_servers.{server_key}.env]",
    ]
    for k, v in (entry.get("env") or {}).items():
        lines.append(f"{k} = {json.dumps(v)}")
    return "\n".join(lines) + "\n"


def _strip_toml_server_block(text: str, server_key: str) -> Tuple[str, bool]:
    esc = re.escape(server_key)
    pattern = re.compile(
        rf"(?ms)^\[mcp_servers\.{esc}(?:\.env)?\]\r?\n(?:^(?!\[).*?(?:\r?\n|\Z))*",
    )
    new_text, n = pattern.subn("", text)
    return new_text.strip(), n > 0


def _upsert_codex_toml(path: Path, server_key: str, entry: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    existing = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    cleaned, _ = _strip_toml_server_block(existing, server_key)
    block = _format_toml_block(server_key, entry)
    updated = (cleaned + "\n\n" + block).lstrip() if cleaned else block
    bak_path = None
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        bak_path = _backup_file(path)
        path.write_text(updated, encoding="utf-8")
    return {"configPath": str(path), "backupPath": str(bak_path) if bak_path else None, "format": "toml"}


def _remove_codex_toml(path: Path, server_key: str, dry_run: bool) -> Dict[str, Any]:
    if not path.exists():
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    existing = path.read_text(encoding="utf-8-sig")
    cleaned, removed = _strip_toml_server_block(existing, server_key)
    if not removed:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    if not dry_run:
        _backup_file(path)
        path.write_text((cleaned + "\n") if cleaned else "", encoding="utf-8")
    return {"configPath": str(path), "status": "REMOVED" if not dry_run else "WOULD_REMOVE"}


def _resolve_client_list(clients: Optional[str | List[str]], cfg_map: Dict[str, Path]) -> List[str]:
    if clients is None or clients == "auto":
        return detect_installed_clients(cfg_map)
    if clients == "all":
        return list(ALL_CLIENT_NAMES)
    raw = clients.split(",") if isinstance(clients, str) else list(clients)
    out = []
    for c in raw:
        name = str(c).strip().lower()
        if not name:
            continue
        if name == "all":
            return list(ALL_CLIENT_NAMES)
        if name == "auto":
            for detected in detect_installed_clients(cfg_map):
                if detected not in out:
                    out.append(detected)
            continue
        if name not in cfg_map:
            raise ValueError(f"Unknown client '{name}'. Supported: {', '.join(ALL_CLIENT_NAMES)}")
        if name not in out:
            out.append(name)
    return out


def install_clients(
    clients: Optional[str | List[str]] = "auto",
    dry_run: bool = False,
    unified_state: bool = False,
    python_exe: Optional[str] = None,
    root_dir: Path = ROOT_DIR,
    config_overrides: Optional[Dict[str, Path]] = None,
) -> Dict[str, Any]:
    cfg_map = default_client_paths()
    if config_overrides:
        cfg_map.update(config_overrides)

    targets = _resolve_client_list(clients, cfg_map)
    results: Dict[str, Any] = {}
    for name in targets:
        path = cfg_map[name]
        entry = build_mcp_entry(name, python_exe=python_exe, root_dir=root_dir, unified_state=unified_state)
        if name == "codex":
            info = _upsert_codex_toml(path, SERVER_KEY, entry, dry_run=dry_run)
        elif name == "vscode":
            info = _upsert_json_config(path, "servers", SERVER_KEY, entry, dry_run=dry_run)
        else:
            root_key = "mcpServers"
            # For Antigravity plugin folder, keep its native "desktop" key if mcp_config.json uses "desktop"
            key = "desktop" if name == "antigravity" else SERVER_KEY
            if name == "antigravity":
                entry = {
                    "command": python_exe or "python",
                    "args": ["mcp/server.py"],
                    "env": {"PYTHONUNBUFFERED": "1", "PYTHONUTF8": "1"},
                }
            info = _upsert_json_config(path, root_key, key, entry, dry_run=dry_run)
        results[name] = {"status": "WOULD_INSTALL" if dry_run else "INSTALLED", **info}

    return {
        "ok": True,
        "dryRun": dry_run,
        "unifiedState": unified_state,
        "clients": results,
    }


def uninstall_clients(
    clients: Optional[str | List[str]] = "auto",
    dry_run: bool = False,
    config_overrides: Optional[Dict[str, Path]] = None,
) -> Dict[str, Any]:
    cfg_map = default_client_paths()
    if config_overrides:
        cfg_map.update(config_overrides)
    targets = _resolve_client_list(clients, cfg_map)
    results: Dict[str, Any] = {}
    for name in targets:
        path = cfg_map[name]
        if name == "codex":
            results[name] = _remove_codex_toml(path, SERVER_KEY, dry_run=dry_run)
        elif name == "vscode":
            results[name] = _remove_json_config(path, "servers", SERVER_KEY, dry_run=dry_run)
        else:
            key = "desktop" if name == "antigravity" else SERVER_KEY
            results[name] = _remove_json_config(path, "mcpServers", key, dry_run=dry_run)
    return {"ok": True, "dryRun": dry_run, "clients": results}


def _check_chrome_native_host() -> Dict[str, Any]:
    if os.name != "nt":
        return {"supported": False}
    try:
        import winreg  # type: ignore

        key_path = r"Software\Google\Chrome\NativeMessagingHosts\com.cu.bridge"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            manifest_path, _ = winreg.QueryValueEx(key, "")
        return {"supported": True, "registered": True, "manifestPath": manifest_path, "manifestExists": Path(manifest_path).exists()}
    except FileNotFoundError:
        return {"supported": True, "registered": False}
    except Exception as exc:
        return {"supported": True, "registered": False, "error": str(exc)}


def run_doctor(root_dir: Path = ROOT_DIR, config_overrides: Optional[Dict[str, Path]] = None) -> Dict[str, Any]:
    import cu

    state_dir = get_state_dir()
    eff_state = lifecycle.resolve_active_state_dir(state_dir, root_dir)
    engine_exe = cu.get_engine_path()
    watchdog_exe = lifecycle.get_watchdog_path(root_dir)
    ping_res = lifecycle._ping_daemon(eff_state, timeout_s=0.35)

    cfg_map = default_client_paths()
    if config_overrides:
        cfg_map.update(config_overrides)

    client_status = {}
    for name, path in cfg_map.items():
        client_status[name] = {
            "configPath": str(path),
            "configExists": path.exists(),
            "parentExists": path.parent.exists(),
        }

    return {
        "ok": engine_exe.exists() and watchdog_exe.exists(),
        "version": __version__,
        "python": sys.version.split()[0],
        "pythonExecutable": sys.executable,
        "rootDir": str(root_dir),
        "stateDir": str(eff_state),
        "binaries": {
            "cuEnginePath": str(engine_exe),
            "cuEngineExists": engine_exe.exists(),
            "cuWatchdogPath": str(watchdog_exe),
            "cuWatchdogExists": watchdog_exe.exists(),
        },
        "daemonRunning": ping_res is not None,
        "daemonInfo": ping_res,
        "killSwitchActive": (eff_state / "KILL_SWITCH").exists(),
        "liveClientLeases": lifecycle.list_live_client_leases(eff_state),
        "chromeNativeHost": _check_chrome_native_host(),
        "clients": client_status,
    }
