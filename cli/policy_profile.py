"""Unified 3-tier Policy Profile loader (`strict` | `turbo` | `unrestricted`) with auto-revert."""

from __future__ import annotations

import ctypes
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import time
from typing import Any, Dict, Optional

DEFAULT_WATCHDOG_CONFIG: Dict[str, Any] = {
    "hotkeys": ["Win+Alt+K", "Ctrl+Alt+Pause"],
    "cornerPanicEnabled": True,
    "cornerHoldMs": 350,
    "tripleEscEnabled": True,
    "tripleEscWindowMs": 600,
    "heartbeatTimeoutMs": 5000,
}

_BOOT_DRIFT_TOLERANCE_MS = 120_000


def get_system_profile_path() -> Path:
    prog_data = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(prog_data) / "LocalComputerUse" / "policy_profile.json"


def _get_boot_session_ms() -> Optional[int]:
    if os.name != "nt":
        return None
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetTickCount64.restype = ctypes.c_uint64
        uptime_ms = int(k32.GetTickCount64())
        now_ms = int(time.time() * 1000)
        return now_ms - uptime_ms
    except Exception:
        return None


def _parse_utc(iso_str: Optional[str]) -> Optional[datetime]:
    if not iso_str:
        return None
    try:
        s = str(iso_str).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _normalize_mode(raw: Any) -> str:
    m = str(raw or "strict").strip().lower()
    if m == "unrestricted":
        return "unrestricted"
    if m == "turbo":
        return "turbo"
    return "strict"


def _check_auto_revert(data: Dict[str, Any]) -> tuple[bool, Optional[str], Optional[int]]:
    """Return (expired, reason, remaining_seconds) for unrestricted profiles."""
    now = datetime.now(timezone.utc)
    remaining_s: Optional[int] = None

    exp_dt = _parse_utc(data.get("expiresAtUtc"))
    if exp_dt is not None:
        delta = int((exp_dt - now).total_seconds())
        if delta <= 0:
            return True, "EXPIRED_TIMER", 0
        remaining_s = delta

    revert_on_reboot = bool(data.get("revertOnReboot", True))
    saved_boot = data.get("bootSessionMs")
    if revert_on_reboot and isinstance(saved_boot, (int, float)):
        cur_boot = _get_boot_session_ms()
        if cur_boot is not None and abs(cur_boot - int(saved_boot)) > _BOOT_DRIFT_TOLERANCE_MS:
            return True, "SYSTEM_REBOOTED", 0

    return False, None, remaining_s


def _normalize_profile(
    raw: Optional[Dict[str, Any]],
    source: str,
    auto_reverted: Optional[str] = None,
) -> Dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    mode = _normalize_mode(data.get("mode"))
    is_turbo = mode == "turbo"
    is_unrestricted = mode == "unrestricted"

    remaining_s: Optional[int] = None
    expires_at: Optional[str] = None
    revert_on_reboot = bool(data.get("revertOnReboot", True))
    if is_unrestricted:
        expired, reason, remaining_s = _check_auto_revert(data)
        if expired:
            mode = "strict"
            is_turbo = False
            is_unrestricted = False
            remaining_s = None
            auto_reverted = reason
        else:
            expires_at = data.get("expiresAtUtc")

    def _bool_opt(key: str, default: bool) -> bool:
        if key in data and isinstance(data[key], bool):
            return data[key]
        return default

    wd_raw = data.get("watchdog") if isinstance(data.get("watchdog"), dict) else {}
    watchdog = {**DEFAULT_WATCHDOG_CONFIG, **wd_raw}

    # If auto-reverted back to strict, ignore stale unrestricted booleans
    if auto_reverted:
        allow_l2 = False
        allow_l3 = False
        allow_t0 = False
    else:
        allow_l2 = _bool_opt("allowL2WithoutApproval", is_turbo or is_unrestricted)
        allow_l3 = _bool_opt("allowL3Targets", is_unrestricted)
        allow_t0 = _bool_opt("allowUnrestrictedTier0", is_unrestricted)

    return {
        "mode": mode,
        "isTurbo": is_turbo,
        "isUnrestricted": is_unrestricted,
        "allowL2WithoutApproval": allow_l2,
        "allowL3Targets": allow_l3,
        "allowUnrestrictedTier0": allow_t0,
        "allowAllBrowserTabs": _bool_opt("allowAllBrowserTabs", False) if not auto_reverted else False,
        "expiresAtUtc": expires_at,
        "remainingSeconds": remaining_s,
        "revertOnReboot": revert_on_reboot,
        "autoRevertedReason": auto_reverted,
        "watchdog": watchdog,
        "source": source,
    }


def load_policy_profile(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Load policy profile matching PolicyProfile.cs precedence 1-to-1."""
    # 1. System-wide Admin-protected profile takes highest precedence
    sys_path = get_system_profile_path()
    if sys_path.exists():
        try:
            parsed = json.loads(sys_path.read_text(encoding="utf-8-sig"))
            return _normalize_profile(parsed, str(sys_path))
        except Exception:
            return _normalize_profile(None, "default_strict_fallback")

    # 2. Explicit dev/test env override when not locked by ProgramData
    env_mode = (os.environ.get("CU_POLICY_PROFILE") or "").strip().lower()
    if env_mode in {"strict", "turbo", "unrestricted"}:
        return _normalize_profile({"mode": env_mode}, "env:CU_POLICY_PROFILE")

    # 3. StateDir-scoped policy_profile.json
    if state_dir is not None:
        local_path = Path(state_dir) / "policy_profile.json"
        if local_path.exists():
            try:
                parsed = json.loads(local_path.read_text(encoding="utf-8-sig"))
                prof = _normalize_profile(parsed, str(local_path))
                if prof.get("autoRevertedReason"):
                    # Persist the safe revert cleanly on disk so all components see strict immediately
                    try:
                        _write_strict_file(local_path, prof.get("watchdog"))
                    except OSError:
                        pass
                return prof
            except Exception:
                return _normalize_profile(None, "default_strict_fallback")

    return _normalize_profile(None, "default_strict")


def _write_strict_file(target: Path, watchdog: Optional[Dict[str, Any]] = None) -> None:
    payload = {
        "mode": "strict",
        "allowL2WithoutApproval": False,
        "allowL3Targets": False,
        "allowUnrestrictedTier0": False,
        "allowAllBrowserTabs": False,
        "watchdog": watchdog or dict(DEFAULT_WATCHDOG_CONFIG),
    }
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_local_policy_profile(
    state_dir: Path,
    mode: str,
    auto_revert_minutes: Optional[int] = None,
    revert_on_reboot: bool = True,
) -> Dict[str, Any]:
    """Update state-dir policy_profile.json (`strict` | `turbo` | `unrestricted`) if not locked by ProgramData."""
    norm = _normalize_mode(mode)
    sys_path = get_system_profile_path()
    if sys_path.exists():
        return {
            "ok": False,
            "status": "SYSTEM_PROFILE_LOCKED",
            "detail": f"System-wide profile at {sys_path} overrides stateDir profile. Re-run elevated install to change.",
            "policyProfile": load_policy_profile(state_dir),
        }

    target = Path(state_dir) / "policy_profile.json"
    target.parent.mkdir(parents=True, exist_ok=True)

    is_turbo = norm == "turbo"
    is_unrestricted = norm == "unrestricted"
    payload: Dict[str, Any] = {
        "mode": norm,
        "allowL2WithoutApproval": is_turbo or is_unrestricted,
        "allowL3Targets": is_unrestricted,
        "allowUnrestrictedTier0": is_unrestricted,
        "allowAllBrowserTabs": False,
        "watchdog": dict(DEFAULT_WATCHDOG_CONFIG),
    }

    if is_unrestricted:
        payload["revertOnReboot"] = bool(revert_on_reboot)
        if revert_on_reboot:
            boot_ms = _get_boot_session_ms()
            if boot_ms is not None:
                payload["bootSessionMs"] = boot_ms
        if auto_revert_minutes is not None and int(auto_revert_minutes) > 0:
            exp = datetime.now(timezone.utc) + timedelta(minutes=int(auto_revert_minutes))
            payload["expiresAtUtc"] = exp.isoformat().replace("+00:00", "Z")

    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {
        "ok": True,
        "status": "PROFILE_UPDATED",
        "policyProfile": load_policy_profile(state_dir),
    }
