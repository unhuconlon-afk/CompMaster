import json
import time
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from cli.policy import classify_action, is_l3_sensitive_text, is_l3_window


def parse_rect_arg(rect_str: str) -> Dict[str, int]:
    """Parse 'x,y,w,h' into a rect dictionary; raises ValueError on invalid format or non-positive size."""
    parts = [int(p.strip()) for p in str(rect_str).split(",")]
    if len(parts) != 4:
        raise ValueError("Rect string must have 4 comma-separated integers: x,y,w,h")
    x, y, w, h = parts
    if w <= 0 or h <= 0:
        raise ValueError("Width and height must be > 0")
    return {"x": x, "y": y, "w": w, "h": h}


def prune_old_pngs(snap_dir: Path, keep: int = 30) -> None:
    """Retain only the newest `keep` PNG files in snap_dir."""
    try:
        if not snap_dir.exists():
            return
        pngs = sorted(snap_dir.glob("*.png"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old_png in pngs[keep:]:
            try:
                old_png.unlink()
            except OSError:
                pass
    except OSError:
        pass


def crop_roi(
    state_dir: Path,
    ref: Optional[str] = None,
    rect: Optional[Dict[str, Any]] = None,
    pad: int = 24,
    max_dim: int = 1024,
    out_path: Optional[str] = None,
    hwnd: Optional[str] = None,
    app: Optional[str] = None,
    ipc_caller: Optional[Callable[[Path, str, Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
    engine_caller: Optional[Callable[[List[str]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Capture and crop a padded, downscaled Tier 3 ROI PNG while enforcing L0-L3 security checks."""
    state_dir = Path(state_dir)
    snapshots_dir = state_dir / "snapshots"
    snapshots_dir.mkdir(parents=True, exist_ok=True)

    if (state_dir / "KILL_SWITCH").exists():
        return {"ok": False, "status": "KILLED_BY_USER", "detail": "Kill switch active."}
    if (state_dir / "PAUSED_FOR_HUMAN").exists():
        return {"ok": False, "status": "PAUSED_FOR_HUMAN", "detail": "Paused for human verification."}

    latest_json_path = snapshots_dir / "latest.json"
    latest_snap: Dict[str, Any] = {}
    if latest_json_path.exists():
        try:
            latest_snap = json.loads(latest_json_path.read_text(encoding="utf-8-sig"))
        except Exception:
            latest_snap = {}

    win_info = latest_snap.get("window", {})
    if is_l3_window(win_info) and not hwnd and not app:
        return {"ok": False, "status": "DENIED_L3", "detail": "L3 sensitive window ROI capture blocked."}

    target_hwnd = hwnd or win_info.get("hwnd")
    target_app = app or win_info.get("processName")
    win_bounds = win_info.get("bounds") if isinstance(win_info.get("bounds"), dict) else {}
    win_w = int(win_bounds.get("w") or win_info.get("width") or 1920)
    win_h = int(win_bounds.get("h") or win_info.get("height") or 1080)

    target_rect: Optional[Dict[str, int]] = None
    if ref:
        elements = latest_snap.get("elements", [])
        matched_el = next(
            (el for el in elements if el.get("refId") == ref or el.get("ref") == ref),
            None,
        )
        if not matched_el:
            return {"ok": False, "status": "REF_NOT_FOUND", "detail": f"Reference {ref} not found in latest snapshot."}

        if matched_el.get("l3Redacted"):
            return {"ok": False, "status": "DENIED_L3", "detail": f"Element {ref} is L3 redacted."}

        level, reason = classify_action(win_info, matched_el, "crop", f"crop {ref}")
        if level == "L3":
            return {"ok": False, "status": "DENIED_L3", "detail": reason}

        bounds = matched_el.get("bounds")
        if isinstance(bounds, dict):
            bx = int(bounds.get("x", 0))
            by = int(bounds.get("y", 0))
            bw = max(1, int(bounds.get("w", 0)))
            bh = max(1, int(bounds.get("h", 0)))
            target_rect = {"x": bx, "y": by, "w": bw, "h": bh}
        else:
            return {"ok": False, "status": "REF_NOT_FOUND", "detail": f"Element {ref} has no valid bounds."}
    elif rect:
        target_rect = {
            "x": int(rect.get("x", 0)),
            "y": int(rect.get("y", 0)),
            "w": max(1, int(rect.get("w", 100))),
            "h": max(1, int(rect.get("h", 100))),
        }

    if out_path:
        out_str = str(out_path)
        norm_parts = Path(out_str).parts
        if ".." in norm_parts or not out_str.lower().endswith(".png"):
            return {"ok": False, "status": "DENIED_L3", "detail": "Output path must be a .png inside <stateDir>/snapshots/ without traversal."}
        resolved_out = Path(out_str).resolve()
        resolved_snaps = snapshots_dir.resolve()
        try:
            rel_snap = resolved_out.relative_to(resolved_snaps)
        except ValueError:
            return {"ok": False, "status": "DENIED_L3", "detail": "Output path must reside strictly inside <stateDir>/snapshots/."}
        if is_l3_sensitive_text(str(rel_snap)):
            return {"ok": False, "status": "DENIED_L3", "detail": "Sensitive filename denied for ROI export."}
        if resolved_out.exists():
            return {"ok": False, "status": "FILE_EXISTS", "detail": "Refusing to overwrite existing PNG file."}
        out_file = resolved_out
    else:
        out_file = snapshots_dir / f"roi_{int(time.time() * 1000)}.png"

    out_file.parent.mkdir(parents=True, exist_ok=True)
    pad = max(0, min(int(pad), 256))
    max_dim = max(32, min(int(max_dim), 4096))

    capture_payload: Dict[str, Any] = {
        "hwnd": target_hwnd,
        "app": None if target_hwnd else target_app,
        "outPath": str(out_file),
        "cropRect": target_rect,
        "pad": pad,
        "maxDim": max_dim,
        "detectBoxes": False,
        "stateDir": str(state_dir),
    }

    start_time = time.time()
    res: Optional[Dict[str, Any]] = None

    if ipc_caller is not None:
        try:
            ipc_res = ipc_caller(state_dir, "capture", capture_payload)
            if ipc_res is not None:
                if ipc_res.get("resultJson") and ipc_res["resultJson"] != "{}":
                    res = json.loads(ipc_res["resultJson"])
                else:
                    res = ipc_res
        except Exception:
            res = None

    if res is None and engine_caller is not None:
        cmd_args = [
            "capture",
            "--out", str(out_file),
            "--pad", str(pad),
            "--max-dim", str(max_dim),
            "--no-boxes",
            "--state-dir", str(state_dir),
        ]
        if target_hwnd:
            cmd_args.extend(["--hwnd", str(target_hwnd)])
        elif target_app:
            cmd_args.extend(["--app", str(target_app)])
        if target_rect:
            cmd_args.extend(["--crop", f"{target_rect['x']},{target_rect['y']},{target_rect['w']},{target_rect['h']}"])
        res = engine_caller(cmd_args)

    if res is None:
        return {"ok": False, "status": "CAPTURE_UNAVAILABLE", "detail": "No capture backend available."}

    if not res.get("ok"):
        return {
            "ok": False,
            "status": res.get("status", "CAPTURE_FAILED"),
            "detail": res.get("detail") or res.get("error") or "ROI capture failed.",
        }

    cap_win = res.get("window") if isinstance(res.get("window"), dict) else win_info
    cap_bounds = cap_win.get("bounds") if isinstance(cap_win.get("bounds"), dict) else {}
    full_w = max(1, int(cap_bounds.get("w") or win_w))
    full_h = max(1, int(cap_bounds.get("h") or win_h))

    roi_w = int(res.get("width") or (target_rect["w"] if target_rect else full_w))
    roi_h = int(res.get("height") or (target_rect["h"] if target_rect else full_h))
    token_savings_pct = max(0.0, round((1.0 - (roi_w * roi_h) / float(full_w * full_h)) * 100.0, 2))

    prune_old_pngs(snapshots_dir, keep=30)
    elapsed_ms = round((time.time() - start_time) * 1000.0, 2)

    return {
        "ok": True,
        "status": "OK",
        "imagePath": str(res.get("imagePath") or out_file),
        "width": roi_w,
        "height": roi_h,
        "captureBackend": res.get("captureBackend", "native"),
        "windowHash": res.get("windowHash", ""),
        "tokenSavingsPct": token_savings_pct,
        "elapsedMs": elapsed_ms,
    }
