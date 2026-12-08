"""Python controller & HMAC fence validator for Win32 PiP Isolation sessions."""

import hashlib
import hmac
import json
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from policy import fold_confusables, is_l3_sensitive_text, normalize_for_policy

BLOCKED_PIP_EXECUTABLES = {
    "cmd", "cmd.exe",
    "powershell", "powershell.exe",
    "pwsh", "pwsh.exe",
    "wscript", "wscript.exe",
    "cscript", "cscript.exe",
    "mshta", "mshta.exe",
    "rundll32", "rundll32.exe",
    "reg", "reg.exe",
    "regedit", "regedit.exe",
    "net", "net.exe", "net1", "net1.exe",
    "sc", "sc.exe",
    "schtasks", "schtasks.exe",
    "bcdedit", "bcdedit.exe",
    "diskpart", "diskpart.exe",
    "wmic", "wmic.exe",
    "certutil", "certutil.exe",
    "bitsadmin", "bitsadmin.exe",
    "msiexec", "msiexec.exe",
    "bash", "bash.exe", "sh", "sh.exe", "wsl", "wsl.exe",
}


def is_blocked_pip_executable(exe_path_or_name: Optional[str]) -> Tuple[bool, str, str]:
    """Check whether an executable is blocked from launching in PiP isolation."""
    raw = normalize_for_policy(exe_path_or_name or "").strip().strip('"\'')
    if not raw:
        return True, "PIP_EXECUTABLE_BLOCKED", "Empty executable path is not allowed."
    if is_l3_sensitive_text(raw):
        return True, "DENIED_L3", f"L3 sensitive executable blocked in PiP mode: '{raw}'."
    fname = Path(raw.replace("\\", "/")).name.lower()
    folded = fold_confusables(fname).lower()
    if fname in BLOCKED_PIP_EXECUTABLES or folded in BLOCKED_PIP_EXECUTABLES:
        return True, "PIP_EXECUTABLE_BLOCKED", f"Shell or privileged system binary '{fname}' cannot be launched directly inside PiP isolation."
    return False, "OK", ""


def _normalize_hwnd_hex(hwnd_str: Optional[str]) -> str:
    if not hwnd_str:
        return ""
    s = str(hwnd_str).strip()
    try:
        val = int(s, 16) if s.lower().startswith("0x") else int(s)
        return f"0x{val:08X}"
    except ValueError:
        return s.upper()


def _compute_pip_session_hmac(key: bytes, session: Dict[str, Any]) -> str:
    allowed_norm = []
    for w in session.get("allowedWindows") or []:
        allowed_norm.append({
            "hwnd": _normalize_hwnd_hex(w.get("hwnd")),
            "pid": int(w.get("pid") or 0),
            "processName": str(w.get("processName") or ""),
            "title": str(w.get("title") or ""),
        })
    canonical_obj = {
        "active": bool(session.get("active", False)),
        "sessionId": str(session.get("sessionId") or ""),
        "mode": str(session.get("mode") or ""),
        "desktopIsolationSupported": bool(session.get("desktopIsolationSupported", False)),
        "allowedWindows": allowed_norm,
        "managedPids": [int(p) for p in (session.get("managedPids") or [])],
        "updatedAtMs": int(session.get("updatedAtMs") or 0),
    }
    raw = json.dumps(canonical_obj, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(key, raw.encode("utf-8"), hashlib.sha256).hexdigest()


def load_verified_pip_session(state_dir: Path) -> Tuple[Optional[Dict[str, Any]], str, str]:
    """Load and HMAC-verify <stateDir>/pip_session.json (fail-closed on tampering)."""
    session_path = Path(state_dir) / "pip_session.json"
    if not session_path.exists():
        return None, "OK", ""

    key_path = Path(state_dir) / "session.key"
    if not key_path.exists():
        return None, "PIP_SESSION_TAMPERED", "pip_session.json exists without session.key."

    try:
        key = bytes.fromhex(key_path.read_text(encoding="utf-8-sig").strip())
        data = json.loads(session_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return None, "PIP_SESSION_TAMPERED", f"Corrupted pip_session.json: {exc}"

    if not isinstance(data, dict) or not data.get("sessionHmac"):
        return None, "PIP_SESSION_TAMPERED", "pip_session.json missing HMAC signature."

    stored = str(data.get("sessionHmac") or "").strip().lower()
    expected = _compute_pip_session_hmac(key, data).lower()
    if not hmac.compare_digest(stored, expected):
        return None, "PIP_SESSION_TAMPERED", "pip_session.json HMAC verification failed."
    return data, "OK", ""


def validate_pip_window_py(state_dir: Path, hwnd: Optional[str], pid: Optional[int] = None) -> Tuple[bool, str, str]:
    """Fail-closed Python check ensuring window belongs to active PiP session (if active)."""
    session, st_code, st_detail = load_verified_pip_session(state_dir)
    if st_code != "OK":
        return False, st_code, st_detail
    if not session or not session.get("active"):
        return True, "OK", ""

    target_hex = _normalize_hwnd_hex(hwnd)
    allowed_windows = session.get("allowedWindows") or []
    managed_pids = {int(p) for p in (session.get("managedPids") or [])}
    allowed_hwnds = {_normalize_hwnd_hex(w.get("hwnd")) for w in allowed_windows}
    allowed_pids = managed_pids | {int(w.get("pid") or 0) for w in allowed_windows if int(w.get("pid") or 0) > 0}

    if (target_hex and target_hex in allowed_hwnds) or (pid is not None and int(pid) > 0 and int(pid) in allowed_pids):
        return True, "OK", ""

    return (
        False,
        "PIP_ISOLATION_VIOLATION",
        f"Window {target_hex or hwnd} (pid={pid}) is outside active PiP session '{session.get('sessionId')}'.",
    )


def pip_command(
    state_dir: Path,
    action: str,
    hwnd: Optional[str] = None,
    app: Optional[str] = None,
    executable: Optional[str] = None,
    args: Optional[List[str]] = None,
    mode: Optional[str] = None,
    kill_apps: bool = False,
    ipc_caller: Optional[Callable] = None,
    engine_caller: Optional[Callable] = None,
) -> Dict[str, Any]:
    """Dispatch PiP lifecycle command to CuEngine daemon IPC (or CLI fallback)."""
    act = (action or "").strip().lower()
    if act == "launch":
        blocked, blk_status, blk_reason = is_blocked_pip_executable(executable)
        if blocked:
            return {"ok": False, "status": blk_status, "detail": blk_reason}
        for a in args or []:
            if is_l3_sensitive_text(str(a)):
                return {"ok": False, "status": "DENIED_L3", "detail": "L3 sensitive secret in launch arguments is denied."}

    payload: Dict[str, Any] = {
        "action": act,
        "hwnd": hwnd,
        "app": app,
        "executable": executable,
        "args": args or [],
        "mode": mode,
        "killApps": bool(kill_apps),
        "stateDir": str(state_dir),
    }

    if ipc_caller is not None:
        ipc = ipc_caller(state_dir, "pip", payload, timeout_s=10.0)
        if ipc and ipc.get("resultJson") and ipc["resultJson"] != "{}":
            return json.loads(ipc["resultJson"])
        if ipc:
            return {"ok": bool(ipc.get("ok")), "status": "IPC_ERROR", "detail": ipc.get("error")}

    if engine_caller is not None:
        req_file = Path(state_dir) / "last_pip_req.json"
        req_file.write_text(json.dumps(payload), encoding="utf-8")
        return engine_caller(["pip", "--request-json", str(req_file)])

    return {"ok": False, "status": "ENGINE_UNAVAILABLE", "detail": "CuEngine daemon and binary unavailable."}
