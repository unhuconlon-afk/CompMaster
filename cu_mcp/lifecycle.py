"""Multi-client reference-counted daemon lifecycle & UAC elevation helpers (`cu_mcp.lifecycle`)."""

from __future__ import annotations

import atexit
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from cu_mcp.paths import ROOT_DIR, ensure_sys_paths

ensure_sys_paths()

import cu  # noqa: E402

CREATE_NO_WINDOW = 0x08000000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259

_LOCK = threading.Lock()
_OWNED_WATCHDOG_PROC: Optional[subprocess.Popen[bytes]] = None
_OWNED_STATE_DIR: Optional[Path] = None
_KEEP_DAEMON: bool = False


def get_watchdog_path(root_dir: Path = ROOT_DIR) -> Path:
    env = os.environ.get("CU_WATCHDOG_PATH")
    if env:
        return Path(env)
    return root_dir / "engine" / "CuWatchdog" / "bin" / "Release" / "net9.0-windows" / "CuWatchdog.exe"


def get_tray_path(root_dir: Path = ROOT_DIR) -> Path:
    env = os.environ.get("CU_TRAY_PATH")
    if env:
        return Path(env)
    return root_dir / "engine" / "CuTray" / "bin" / "Release" / "net9.0-windows" / "CuTray.exe"


def is_tray_disabled() -> bool:
    if os.name != "nt":
        return True
    if os.environ.get("CU_DISABLE_TRAY") == "1":
        return True
    if "unittest" in sys.modules or "pytest" in sys.modules:
        return True
    return False


def ensure_control_center_and_tray(
    state_dir: Path,
    root_dir: Path = ROOT_DIR,
    open_browser: bool = False,
    start_tray: bool = True,
    stay_open: bool = False,
) -> Optional[Dict[str, Any]]:
    """Lazily start the localhost Control Center and Windows System Tray icon."""
    try:
        from cu_mcp.control_center import ensure_control_center_process

        meta = ensure_control_center_process(Path(state_dir), root_dir=root_dir)
    except Exception:
        meta = None

    tray_started = False
    if start_tray and not is_tray_disabled():
        tray_exe = get_tray_path(root_dir)
        if tray_exe.exists():
            cmd = [str(tray_exe), "--state-dir", str(state_dir)]
            if meta and meta.get("url"):
                cmd += ["--url", str(meta["url"])]
            if stay_open:
                cmd.append("--stay-open")
            try:
                subprocess.Popen(
                    cmd,
                    cwd=str(root_dir),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                tray_started = True
            except Exception:
                pass

    opened = False
    if open_browser and meta and meta.get("url"):
        try:
            import webbrowser

            opened = bool(webbrowser.open(str(meta["url"])))
        except Exception:
            opened = False

    if meta is not None:
        return {**meta, "trayStarted": tray_started, "openedInBrowser": opened}
    return None


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            k32.GetExitCodeProcess.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            handle = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                err = ctypes.get_last_error()
                return err == 5  # Access denied means process exists at higher privilege
            try:
                code = wintypes.DWORD(0)
                if k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return int(code.value) == _STILL_ACTIVE
                return True
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _clients_dir(state_dir: Path) -> Path:
    d = Path(state_dir) / "clients"
    d.mkdir(parents=True, exist_ok=True)
    return d


def register_client_lease(
    state_dir: Path,
    client_name: str = "stdio",
    pid: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Path:
    eff_pid = int(pid or os.getpid())
    cdir = _clients_dir(state_dir)
    lease_path = cdir / f"{eff_pid}.lease"
    payload = {
        "pid": eff_pid,
        "client": str(client_name or "unknown"),
        "startedAt": time.time(),
        **(extra or {}),
    }
    lease_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    return lease_path


def unregister_client_lease(state_dir: Path, pid: Optional[int] = None) -> None:
    eff_pid = int(pid or os.getpid())
    lease_path = Path(state_dir) / "clients" / f"{eff_pid}.lease"
    try:
        lease_path.unlink(missing_ok=True)
    except OSError:
        pass


def list_live_client_leases(
    state_dir: Path,
    exclude_pid: Optional[int] = None,
    prune_dead: bool = True,
) -> List[Dict[str, Any]]:
    cdir = Path(state_dir) / "clients"
    if not cdir.exists():
        return []
    live: List[Dict[str, Any]] = []
    for lf in sorted(cdir.glob("*.lease")):
        try:
            pid = int(lf.stem)
        except ValueError:
            if prune_dead:
                try:
                    lf.unlink(missing_ok=True)
                except OSError:
                    pass
            continue
        if not _is_pid_alive(pid):
            if prune_dead:
                try:
                    lf.unlink(missing_ok=True)
                except OSError:
                    pass
            continue
        if exclude_pid is not None and pid == int(exclude_pid):
            continue
        try:
            data = json.loads(lf.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                data.setdefault("pid", pid)
                live.append(data)
            else:
                live.append({"pid": pid})
        except Exception:
            live.append({"pid": pid})
    return live


def set_keep_daemon(keep: bool) -> None:
    global _KEEP_DAEMON
    _KEEP_DAEMON = bool(keep)


def _ping_daemon(state_dir: Path, timeout_s: float = 0.45) -> Optional[Dict[str, Any]]:
    ipc = cu._try_ipc(state_dir, "ping", {}, timeout_s=timeout_s)
    if not ipc or not ipc.get("ok"):
        return None
    try:
        res = json.loads(ipc.get("resultJson") or "{}")
        return res if isinstance(res, dict) else {"ok": True}
    except Exception:
        return {"ok": True}


def resolve_active_state_dir(default_state_dir: Path, root_dir: Path = ROOT_DIR) -> Path:
    """Reuse an active state dir if an external/elevated daemon is already running."""
    if os.environ.get("CU_STATE_DIR"):
        return default_state_dir
    if (default_state_dir / "session.key").exists():
        if _ping_daemon(default_state_dir, timeout_s=0.35) is not None:
            return default_state_dir
    legacy_dir = root_dir / ".cu_state"
    if legacy_dir != default_state_dir and (legacy_dir / "session.key").exists() and (legacy_dir / "daemon.pid").exists():
        if _ping_daemon(legacy_dir, timeout_s=0.35) is not None:
            return legacy_dir
    return default_state_dir


def ensure_desktop_daemon(
    state_dir: Path,
    root_dir: Path = ROOT_DIR,
    startup_timeout_s: float = 4.0,
) -> Dict[str, Any]:
    """Ensure CuWatchdog + CuEngine are running on the real desktop session (lazy bootstrap)."""
    global _OWNED_WATCHDOG_PROC, _OWNED_STATE_DIR

    eff_state_dir = resolve_active_state_dir(state_dir, root_dir)
    if (eff_state_dir / "KILL_SWITCH").exists():
        return {
            "ok": False,
            "status": "KILLED_BY_USER",
            "stateDir": str(eff_state_dir),
            "detail": "KILL_SWITCH is active; refusing auto-restart. Call cu_control(action='resume_kill', approved=True) after verifying safety.",
        }

    live_ping = _ping_daemon(eff_state_dir, timeout_s=0.45)
    if live_ping is not None:
        if not is_tray_disabled():
            ensure_control_center_and_tray(eff_state_dir, root_dir=root_dir, open_browser=False, start_tray=True)
        return {
            "ok": True,
            "status": "DAEMON_READY",
            "reused": True,
            "stateDir": str(eff_state_dir),
            "ping": live_ping,
        }

    engine_exe = cu.get_engine_path()
    watchdog_exe = get_watchdog_path(root_dir)
    if not engine_exe.exists():
        return {
            "ok": False,
            "status": "ENGINE_MISSING",
            "stateDir": str(eff_state_dir),
            "detail": f"CuEngine.exe not found at {engine_exe}.",
        }
    if not watchdog_exe.exists():
        return {
            "ok": False,
            "status": "WATCHDOG_MISSING",
            "stateDir": str(eff_state_dir),
            "detail": f"CuWatchdog.exe not found at {watchdog_exe}.",
        }

    eff_state_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(watchdog_exe),
        "--engine",
        str(engine_exe),
        "--state-dir",
        str(eff_state_dir),
    ]
    creationflags = CREATE_NO_WINDOW if os.name == "nt" else 0
    proc = subprocess.Popen(
        cmd,
        cwd=str(root_dir),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )
    with _LOCK:
        _OWNED_WATCHDOG_PROC = proc
        _OWNED_STATE_DIR = eff_state_dir

    deadline = time.time() + max(0.5, startup_timeout_s)
    while time.time() < deadline:
        if proc.poll() is not None:
            return {
                "ok": False,
                "status": "BOOTSTRAP_EXITED",
                "stateDir": str(eff_state_dir),
                "returncode": proc.returncode,
                "detail": f"CuWatchdog exited early with code {proc.returncode}.",
            }
        ping_res = _ping_daemon(eff_state_dir, timeout_s=0.35)
        if ping_res is not None:
            if not is_tray_disabled():
                ensure_control_center_and_tray(eff_state_dir, root_dir=root_dir, open_browser=False, start_tray=True)
            return {
                "ok": True,
                "status": "DAEMON_READY",
                "reused": False,
                "spawnedByMcp": True,
                "watchdogPid": proc.pid,
                "stateDir": str(eff_state_dir),
                "ping": ping_res,
            }
        time.sleep(0.06)

    return {
        "ok": False,
        "status": "BOOTSTRAP_TIMEOUT",
        "stateDir": str(eff_state_dir),
        "watchdogPid": proc.pid,
        "detail": f"Timed out waiting {startup_timeout_s:.1f}s for CuEngine Named Pipe IPC.",
    }


def shutdown_if_owned(force: bool = False, keep_daemon: Optional[bool] = None) -> bool:
    """Clean up owned watchdog/daemon ONLY when no other client leases remain active."""
    global _OWNED_WATCHDOG_PROC, _OWNED_STATE_DIR
    with _LOCK:
        proc = _OWNED_WATCHDOG_PROC
        sd = _OWNED_STATE_DIR
        if sd is not None:
            unregister_client_lease(sd, os.getpid())
        keep = _KEEP_DAEMON if keep_daemon is None else bool(keep_daemon)
        if not force and keep:
            return False
        if not force and sd is not None:
            others = list_live_client_leases(sd, exclude_pid=os.getpid())
            if others:
                return False
        _OWNED_WATCHDOG_PROC = None
        if proc is None:
            return False

    try:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=2.0)
        return True
    except Exception:
        try:
            proc.kill()
            return True
        except Exception:
            return False


atexit.register(shutdown_if_owned)


def trigger_uac_elevation(
    root_dir: Path = ROOT_DIR,
    profile: str = "unrestricted",
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Launch scripts/install_elevated_service.ps1 via Windows UAC ('runas') for 1-click uiAccess elevation."""
    script_path = root_dir / "scripts" / "install_elevated_service.ps1"
    if not script_path.exists():
        return {"ok": False, "status": "INSTALLER_MISSING", "detail": f"Missing {script_path}"}

    norm_prof = "unrestricted" if str(profile).strip().lower() == "unrestricted" else "strict"
    eff_state = state_dir or cu.get_state_dir()
    ps_args = (
        f'-NoProfile -ExecutionPolicy Bypass -File "{script_path}" '
        f'-Profile {norm_prof} -StateDir "{eff_state}"'
    )
    if os.name != "nt":
        return {"ok": False, "status": "UNSUPPORTED_OS", "detail": "UAC elevation requires Windows."}

    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", ps_args, str(root_dir), 1)
    if int(rc) <= 32:
        return {
            "ok": False,
            "status": "UAC_CANCELLED_OR_FAILED",
            "shellExecuteCode": int(rc),
            "detail": "Windows UAC prompt was cancelled or failed to launch.",
        }
    return {
        "ok": True,
        "status": "ELEVATION_TRIGGERED",
        "profile": norm_prof,
        "stateDir": str(eff_state),
        "detail": "UAC elevation dialog launched. Once installation finishes, re-run cu_status or your action.",
    }
