import argparse
import ctypes
from ctypes import wintypes
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

CLI_DIR = Path(__file__).resolve().parent
ROOT_DIR = CLI_DIR.parent
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from audit_worm import WormAuditLog
from daemon.tier1_browser.aria_normalizer import normalize_cdp_snapshot
from daemon.tier1_browser.human_takeover import (
    clear_paused_for_human,
    detect_human_takeover,
    get_paused_for_human,
    set_paused_for_human,
)
from daemon.tier2_vision import (
    close_ocr_worker,
    detect_ui_elements,
    fuse_uia_and_vision,
    render_som_overlay,
    run_ocr,
    should_trigger_tier2,
)
from daemon.tier3_roi.roi_cropper import crop_roi, parse_rect_arg, prune_old_pngs
from daemon.pip_isolation import pip_command, validate_pip_window_py
from daemon.skill_compiler import (
    SkillCompilationError,
    SkillStore,
    SkillTamperedError,
    TraceRecorder,
    compile_skill_from_traces,
    mine_compilable_skills,
    run_compiled_skill,
    validate_skill_id,
)
from policy import (
    classify_action,
    classify_launch_action,
    classify_mouse_action,
    is_l3_window,
    mask_l3_elements,
    mask_l3_windows,
    normalize_key_combo,
    wrap_untrusted_ui,
)
from policy_profile import load_policy_profile, write_local_policy_profile
from token_telemetry import compact_summary, render_dashboard_html, summarize_metrics
import tier0

DEFAULT_ENGINE = ROOT_DIR / "engine" / "CuEngine" / "bin" / "Release" / "net9.0-windows" / "CuEngine.exe"


def get_state_dir() -> Path:
    env = os.environ.get("CU_STATE_DIR")
    if env:
        p = Path(env)
    else:
        plugin_data = os.environ.get("PLUGIN_DATA")
        if plugin_data:
            p = Path(plugin_data) / "cu_state"
        elif (ROOT_DIR / ".cu_state" / "session.key").exists() or os.name != "nt":
            p = ROOT_DIR / ".cu_state"
        else:
            local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
            p = Path(local_app) / "LocalComputerUse" / "state"
    p.mkdir(parents=True, exist_ok=True)
    (p / "snapshots").mkdir(parents=True, exist_ok=True)
    return p


def get_engine_path() -> Path:
    env = os.environ.get("CU_ENGINE_PATH")
    return Path(env) if env else DEFAULT_ENGINE


def _next_snapshot_id(snap_dir: Path) -> str:
    existing = sorted(snap_dir.glob("s*.yml"))
    if not existing:
        return "s0001"
    last = existing[-1].stem
    try:
        num = int(last[1:]) + 1
    except ValueError:
        num = len(existing) + 1
    return f"s{num:04d}"


def _get_windows_username() -> str:
    if os.name == "nt":
        try:
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            advapi32.GetUserNameW.argtypes = [wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
            advapi32.GetUserNameW.restype = wintypes.BOOL
            size = wintypes.DWORD(256)
            buf = ctypes.create_unicode_buffer(size.value)
            if advapi32.GetUserNameW(buf, ctypes.byref(size)) and buf.value:
                return buf.value
        except Exception:
            pass
    return os.environ.get("USERNAME") or getpass.getuser()


def _try_named_pipe_ipc(
    env: Dict[str, Any],
    timeout_s: float = 5.0,
    expected_pid: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    if os.name != "nt":
        return None

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    ERROR_FILE_NOT_FOUND = 2
    ERROR_PIPE_BUSY = 231
    ERROR_BROKEN_PIPE = 109
    ERROR_MORE_DATA = 234

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
        kernel32.WaitNamedPipeW.restype = wintypes.BOOL
        kernel32.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
        kernel32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
        kernel32.WriteFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        kernel32.WriteFile.restype = wintypes.BOOL
        kernel32.ReadFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        kernel32.ReadFile.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
    except Exception:
        return None

    pipe_path = rf"\\.\pipe\cu_daemon_{_get_windows_username()}"
    handle = INVALID_HANDLE_VALUE
    deadline = time.time() + min(timeout_s, 1.5)
    while True:
        handle = kernel32.CreateFileW(
            pipe_path,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle not in (None, 0, INVALID_HANDLE_VALUE):
            break
        err = ctypes.get_last_error()
        if err == ERROR_PIPE_BUSY:
            wait_ms = max(50, min(int(timeout_s * 1000), 1000))
            kernel32.WaitNamedPipeW(pipe_path, wait_ms)
        elif err == ERROR_FILE_NOT_FOUND and time.time() < deadline:
            time.sleep(0.02)
        else:
            return None
        if time.time() >= deadline:
            return None

    try:
        if expected_pid is not None and expected_pid > 0:
            server_pid = wintypes.ULONG(0)
            if not kernel32.GetNamedPipeServerProcessId(handle, ctypes.byref(server_pid)) or int(server_pid.value) != expected_pid:
                return None

        data = (json.dumps(env, ensure_ascii=False) + "\n").encode("utf-8")
        offset = 0
        written = wintypes.DWORD(0)
        while offset < len(data):
            rem = len(data) - offset
            wbuf = (ctypes.c_ubyte * rem).from_buffer_copy(data[offset:])
            ok = kernel32.WriteFile(handle, wbuf, rem, ctypes.byref(written), None)
            if not ok or written.value == 0:
                return None
            offset += written.value

        chunks: List[bytes] = []
        rbuf = (ctypes.c_ubyte * 65536)()
        nread = wintypes.DWORD(0)
        while True:
            ok = kernel32.ReadFile(handle, rbuf, 65536, ctypes.byref(nread), None)
            if nread.value > 0:
                chunks.append(bytes(rbuf[: nread.value]))
            if ok:
                if nread.value == 0 or (chunks and b"\n" in chunks[-1]):
                    break
            else:
                err = ctypes.get_last_error()
                if err == ERROR_MORE_DATA:
                    continue
                if err == ERROR_BROKEN_PIPE:
                    break
                return None

        raw = b"".join(chunks).decode("utf-8-sig").strip()
        if not raw:
            return None
        return json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, OSError):
        return None
    finally:
        kernel32.CloseHandle(handle)


def _build_signed_envelope(key: bytes, command: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    req_id = f"{int(time.time() * 1000)}_{secrets.token_hex(4)}"
    nonce = secrets.token_hex(8)
    ts_ms = int(time.time() * 1000)
    payload_json = json.dumps(payload, separators=(",", ":"))
    canonical = f"{req_id}|{command}|{payload_json}|{nonce}|{ts_ms}"
    sig = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "id": req_id,
        "command": command,
        "payloadJson": payload_json,
        "nonce": nonce,
        "tsMs": ts_ms,
        "hmac": sig,
    }


def _poll_file_queue(req_dir: Path, resp_dir: Path, env: Dict[str, Any], timeout_s: float) -> Optional[Dict[str, Any]]:
    if not req_dir.exists():
        return None
    resp_dir.mkdir(parents=True, exist_ok=True)
    req_id = env["id"]
    req_file = req_dir / f"{req_id}.json"
    tmp_file = req_dir / f"{req_id}.tmp"
    tmp_file.write_text(json.dumps(env), encoding="utf-8")
    tmp_file.replace(req_file)

    resp_file = resp_dir / f"{req_id}.json"
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if resp_file.exists():
            raw = resp_file.read_text(encoding="utf-8-sig")
            try:
                resp_file.unlink()
            except OSError:
                pass
            return json.loads(raw)
        time.sleep(0.03)
    return None


def _try_ipc(state_dir: Path, command: str, payload: Dict[str, Any], timeout_s: float = 5.0) -> Optional[Dict[str, Any]]:
    """Send HMAC-signed command via Named Pipe first, then Workspace IPC queue fallback."""
    pid_file = state_dir / "daemon.pid"
    key_file = state_dir / "session.key"
    req_dir = state_dir / "ipc" / "requests"
    resp_dir = state_dir / "ipc" / "responses"
    if not (pid_file.exists() and key_file.exists()):
        return None

    try:
        key = bytes.fromhex(key_file.read_text(encoding="utf-8-sig").strip())
    except (ValueError, OSError):
        return None

    try:
        expected_pid: Optional[int] = int(pid_file.read_text(encoding="utf-8-sig").strip())
    except (ValueError, OSError):
        expected_pid = None

    env = _build_signed_envelope(key, command, payload)

    pipe_resp = _try_named_pipe_ipc(env, timeout_s=timeout_s, expected_pid=expected_pid)
    if pipe_resp is not None:
        return pipe_resp

    return _poll_file_queue(req_dir, resp_dir, env, timeout_s)


def _try_browser_ipc(state_dir: Path, command: str, payload: Dict[str, Any], timeout_s: float = 5.0) -> Optional[Dict[str, Any]]:
    """Send HMAC-signed command to the Phase 2 Chrome Native Messaging browser_ipc queue."""
    key_file = state_dir / "session.key"
    req_dir = state_dir / "browser_ipc" / "requests"
    resp_dir = state_dir / "browser_ipc" / "responses"
    if not (key_file.exists() and req_dir.exists()):
        return None

    try:
        key = bytes.fromhex(key_file.read_text(encoding="utf-8-sig").strip())
    except (ValueError, OSError):
        return None

    env = _build_signed_envelope(key, command, payload)
    return _poll_file_queue(req_dir, resp_dir, env, timeout_s)


def _run_engine(args: List[str]) -> Dict[str, Any]:
    exe = get_engine_path()
    if not exe.exists():
        return {"ok": False, "error": f"CuEngine.exe not found at {exe}. Run dotnet build first."}
    proc = subprocess.run([str(exe), *args], capture_output=True, text=True, timeout=20)
    out = (proc.stdout or "").strip()
    if not out:
        return {"ok": False, "error": (proc.stderr or "").strip() or f"Exit {proc.returncode}"}
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return {"ok": False, "error": out}


def _extract_bounds(el: Dict[str, Any]) -> List[int]:
    b = el.get("bounds")
    if isinstance(b, dict):
        return [int(b.get("x", 0)), int(b.get("y", 0)), int(b.get("w", 0)), int(b.get("h", 0))]
    if isinstance(b, list) and len(b) >= 4:
        return [int(b[0]), int(b[1]), int(b[2]), int(b[3])]
    return [0, 0, 0, 0]


def format_snapshot_yaml(snap: Dict[str, Any]) -> str:
    w = snap.get("window", {})
    lines = [
        f"window:",
        f"  hwnd: \"{w.get('hwnd', '')}\"",
        f"  pid: {w.get('pid', 0)}",
        f"  process: \"{w.get('processName', '')}\"",
        f"  title: {json.dumps(w.get('title', ''), ensure_ascii=False)}",
        f"  dpi: {w.get('dpi', 96)}",
        f"  integrity: \"{w.get('integrityLevel', 'Unknown')}\"",
        f"stats:",
        f"  raw_nodes: {snap.get('rawNodeCount', 0)}",
        f"  filtered_nodes: {snap.get('filteredNodeCount', 0)}",
        f"  scan_ms: {snap.get('scanMs', 0)}",
        f"  tree_hash: \"{snap.get('treeHash', '')}\"",
        f"elements:",
    ]
    for el in snap.get("elements", []):
        bx, by, bw, bh = _extract_bounds(el)
        pats = ",".join(el.get("patterns", []))
        extra = ""
        if el.get("source"):
            extra += f" | source: {el.get('source')}"
        if el.get("patchHash"):
            extra += f" | patch_hash: {el.get('patchHash')}"
        lines.append(
            f"  - ref: {el.get('refId')} | role: {el.get('controlType')} | "
            f"name: {json.dumps(el.get('name', ''), ensure_ascii=False)} | "
            f"id: {json.dumps(el.get('automationId', ''), ensure_ascii=False)} | "
            f"patterns: [{pats}] | enabled: {str(el.get('isEnabled', True)).lower()} | "
            f"bounds: [{bx}, {by}, {bw}, {bh}]{extra}"
        )
    return "\n".join(lines) + "\n"


def _is_interactive_element(el: Dict[str, Any]) -> bool:
    pats = {str(p).lower() for p in (el.get("patterns") or [])}
    if pats & {"invoke", "value", "toggle", "select", "expand"}:
        return True
    role = str(el.get("controlType") or "")
    return role in {"Edit", "Button", "Hyperlink", "ComboBox", "CheckBox", "RadioButton", "TabItem", "MenuItem", "ListItem"}


def format_compact_snapshot(
    snap: Dict[str, Any],
    snap_file: Path,
    prev_snap: Optional[Dict[str, Any]] = None,
    diff_only: bool = False,
    max_inline: int = 80,
    query: Optional[str] = None,
    interactive_only: bool = False,
) -> str:
    w = snap.get("window", {})
    vis_meta = ""
    if snap.get("visionTriggered"):
        vis_meta = f" vision=1 vision_ms={snap.get('visionMs', 0)} v_count={snap.get('visionCount', 0)}"
        if snap.get("somImagePath"):
            vis_meta += f" som={Path(str(snap['somImagePath'])).as_posix()}"
    elif snap.get("visionError"):
        vis_meta = f" vision=0 vision_status={snap.get('visionStatus', 'ERROR')} vision_error={json.dumps(str(snap.get('visionError')), ensure_ascii=False)}"
    url_part = f" url={json.dumps(w.get('url'), ensure_ascii=False)}" if w.get("url") else ""
    lines = [
        f"window: hwnd={w.get('hwnd')} pid={w.get('pid')} process={w.get('processName')} title={json.dumps(w.get('title', ''), ensure_ascii=False)}{url_part} dpi={w.get('dpi')}",
        f"snapshot_file: {snap_file.as_posix()} hash={snap.get('treeHash')} raw={snap.get('rawNodeCount')} kept={snap.get('filteredNodeCount')} scan_ms={snap.get('scanMs')}{vis_meta}",
        "elements:",
    ]
    prev_map = {}
    if diff_only and prev_snap:
        for pe in prev_snap.get("elements", []):
            key = (pe.get("controlType"), pe.get("automationId"), pe.get("name"))
            prev_map[key] = pe

    q_low = query.strip().lower() if isinstance(query, str) and query.strip() else ""
    inline_cap = max(1, int(max_inline or 80))

    matched: List[Dict[str, Any]] = []
    for el in snap.get("elements", []):
        if diff_only and prev_map:
            key = (el.get("controlType"), el.get("automationId"), el.get("name"))
            old = prev_map.get(key)
            if old and old.get("isEnabled") == el.get("isEnabled") and old.get("valuePreview") == el.get("valuePreview"):
                continue
        if interactive_only and not _is_interactive_element(el):
            continue
        if q_low:
            hay = " ".join(
                str(el.get(k) or "")
                for k in ("name", "automationId", "valuePreview", "controlType")
            ).lower()
            if q_low not in hay:
                continue
        matched.append(el)

    count = 0
    for el in matched:
        bx, by, bw, bh = _extract_bounds(el)
        disp_pats = [str(p) for p in (el.get("patterns") or []) if str(p) != "scroll_item"]
        pats_str = f" [{','.join(disp_pats)}]" if disp_pats else ""
        val = f" val={json.dumps(el.get('valuePreview'), ensure_ascii=False)}" if el.get("valuePreview") else ""
        dis = " [DISABLED]" if not el.get("isEnabled", True) else ""
        auto = f" id={el.get('automationId')}" if el.get("automationId") else ""
        lines.append(
            f"  - {el.get('refId')}: {el.get('controlType')} {json.dumps(el.get('name', ''), ensure_ascii=False)}{auto}{pats_str}{dis}{val} ({bx},{by},{bw},{bh})"
        )
        count += 1
        if count >= inline_cap:
            rem = len(matched) - count
            if rem > 0:
                lines.append(f"  ... ({rem} more elements in {snap_file.as_posix()})")
            break
    if count == 0:
        if diff_only:
            lines.append("  (no structural element changes)")
        elif q_low or interactive_only:
            lines.append("  (no matching elements)")
    return "\n".join(lines)


def _compute_snapshot_hmac(state_dir: Path, snap: Dict[str, Any]) -> Optional[str]:
    key_file = state_dir / "session.key"
    if not key_file.exists():
        return None
    try:
        key = bytes.fromhex(key_file.read_text(encoding="utf-8-sig").strip())
    except (ValueError, OSError):
        return None
    canonical = json.dumps(
        {
            "window": snap.get("window", {}),
            "treeHash": snap.get("treeHash", ""),
            "elements": snap.get("elements", []),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _verify_snapshot_integrity(state_dir: Path, snap: Dict[str, Any]) -> bool:
    """Verify HMAC signature on latest.json if signed with session.key (C1 anti-tamper)."""
    stored = snap.get("snapshotHmac")
    if not stored:
        return True
    expected = _compute_snapshot_hmac(state_dir, snap)
    if expected is None:
        return True
    return hmac.compare_digest(str(stored).lower(), expected.lower())


def save_snapshot_and_render(
    state_dir: Path,
    snap: Dict[str, Any],
    diff_only: bool = False,
    max_inline: int = 80,
    query: Optional[str] = None,
    interactive_only: bool = False,
) -> str:
    snap_dir = state_dir / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    latest_path = snap_dir / "latest.json"
    prev_snap = json.loads(latest_path.read_text(encoding="utf-8-sig")) if latest_path.exists() else None

    if is_l3_window(snap.get("window"), state_dir=state_dir):
        snap = {
            "window": mask_l3_windows([snap["window"]])[0],
            "rawNodeCount": 0,
            "filteredNodeCount": 0,
            "scanMs": snap.get("scanMs", 0),
            "treeHash": "REDACTED_L3",
            "elements": [],
        }
    else:
        snap = dict(snap)
        if not load_policy_profile(state_dir).get("allowL3Targets"):
            snap["elements"] = mask_l3_elements(snap.get("elements", []))

    sig = _compute_snapshot_hmac(state_dir, snap)
    if sig:
        snap["snapshotHmac"] = sig
    else:
        snap.pop("snapshotHmac", None)

    sid = _next_snapshot_id(snap_dir)
    yml_path = snap_dir / f"{sid}.yml"
    yml_path.write_text(format_snapshot_yaml(snap), encoding="utf-8")
    latest_path.write_text(json.dumps(snap, indent=2, ensure_ascii=False), encoding="utf-8")

    # Enforce bounded plaintext snapshot retention (keep latest 50)
    all_snaps = sorted(snap_dir.glob("s*.yml"))
    for old_snap in all_snaps[:-50]:
        try:
            old_snap.unlink()
        except OSError:
            pass

    nonce = secrets.token_hex(4)
    compact = format_compact_snapshot(
        snap,
        yml_path,
        prev_snap,
        diff_only=diff_only,
        max_inline=max_inline,
        query=query,
        interactive_only=interactive_only,
    )
    return wrap_untrusted_ui(compact, nonce)


def _find_element_in_snapshot(snap: Dict[str, Any], ref_id: str) -> Optional[Dict[str, Any]]:
    for el in snap.get("elements", []):
        if el.get("refId") == ref_id:
            return el
    return None


def _capture_and_fuse_tier2(
    state_dir: Path,
    snap: Dict[str, Any],
    reason: str,
    render_som: bool = False,
) -> Dict[str, Any]:
    """Run daemon in-memory vision_scan (WGC/PrintWindow + warm WinRT OCR + box detection) and fuse v1..vN."""
    win = snap.get("window", {})
    if is_l3_window(win):
        return snap

    snap_dir = state_dir / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    # H4 Hardening: Do NOT write raw cap_*.png to disk unless --som is requested (and unlink it right after rendering).
    cap_png = (snap_dir / f"cap_{int(time.time() * 1000)}_{secrets.token_hex(3)}.png") if render_som else None
    hwnd = str(win.get("hwnd") or "")

    t0 = time.perf_counter()
    cap_payload: Dict[str, Any] = {
        "hwnd": hwnd,
        "outPath": str(cap_png) if cap_png is not None else None,
        "detectBoxes": True,
        "includeOcr": True,
        "redactL3Pixels": True,
        "stateDir": str(state_dir),
    }

    try:
        ipc = _try_ipc(state_dir, "vision_scan", cap_payload, timeout_s=10.0)
        if ipc:
            cap_res = json.loads(ipc["resultJson"]) if ipc.get("resultJson") and ipc["resultJson"] != "{}" else {"ok": False, "status": "CAPTURE_IPC_ERROR", "detail": ipc.get("error")}
        else:
            cli_args = ["capture", "--hwnd", hwnd, "--include-ocr", "--state-dir", str(state_dir)]
            if cap_png is not None:
                cli_args += ["--out", str(cap_png)]
            cap_res = _run_engine(cli_args)

        if not cap_res.get("ok"):
            # M7 Hardening: Surface explicit vision error metadata instead of failing silently.
            out_err = dict(snap)
            out_err["visionTriggered"] = False
            out_err["visionStatus"] = cap_res.get("status", "CAPTURE_FAILED")
            out_err["visionError"] = cap_res.get("detail") or cap_res.get("error") or "Vision capture failed."
            return out_err

        # Prefer daemon warm OCR phrases (H2: <500ms even from cold CLI subprocesses)
        ocr_phrases = cap_res.get("ocrPhrases")
        if ocr_phrases is None and cap_png is not None and cap_png.exists():
            ocr_phrases = run_ocr(cap_png, (cap_res.get("window") or win).get("bounds")).get("phrases", [])
        ocr_phrases = ocr_phrases or []

        det_boxes = detect_ui_elements(cap_res, cap_png)
        client_top = cap_res.get("clientTopOffset")
        if cap_res.get("window"):
            snap = dict(snap)
            snap["window"] = dict(snap.get("window", {}), bounds=cap_res["window"].get("bounds", win.get("bounds")))
            if client_top is not None:
                snap["window"]["clientTopOffset"] = client_top

        fused = fuse_uia_and_vision(
            snap,
            ocr_phrases,
            det_boxes,
            str(cap_png) if (cap_png is not None and cap_png.exists()) else None,
            vision_reason=reason,
            client_top_offset=client_top,
        )
        fused["visionMs"] = round((time.perf_counter() - t0) * 1000.0, 2)
        fused["visionStatus"] = "OK"
        fused["captureBackend"] = cap_res.get("captureBackend", "")
        fused["wgcDiagnostic"] = cap_res.get("wgcDiagnostic", "")
        fused["windowHash"] = cap_res.get("windowHash", "")
        fused["ocrPhrases"] = [p.get("text", "") for p in ocr_phrases if p.get("text")]

        if render_som and cap_png is not None and cap_png.exists():
            som_png = snap_dir / f"som_{int(time.time() * 1000)}_{secrets.token_hex(3)}.png"
            render_som_overlay(cap_png, som_png, fused)
            fused["somImagePath"] = str(som_png)

        prune_old_pngs(snap_dir, keep=30)
        return fused
    finally:
        # H4 Hardening: Always remove temporary raw capture PNG so unannotated screenshots are never retained on disk.
        if cap_png is not None and cap_png.exists():
            try:
                cap_png.unlink()
            except OSError:
                pass


def cmd_state(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)

    max_inline = int(getattr(args, "max_inline", 80) or 80)
    query = getattr(args, "query", None)
    interactive_only = bool(getattr(args, "interactive_only", False))
    scope = str(getattr(args, "scope", None) or "content")

    if getattr(args, "browser", False):
        ipc = _try_browser_ipc(state_dir, "browser_snapshot", {"tabId": args.tab_id})
        if not ipc or not ipc.get("ok"):
            err = (ipc or {}).get("error") or (ipc or {}).get("status") or "Browser Native Messaging bridge not connected."
            print(json.dumps({"ok": False, "status": "BROWSER_BRIDGE_UNAVAILABLE", "error": err}, ensure_ascii=False))
            return 2

        raw_payload = json.loads(ipc["resultJson"]) if ipc.get("resultJson") else ipc
        if "mainAxNodes" in raw_payload:
            snap = normalize_cdp_snapshot(
                raw_payload.get("tabInfo", {}),
                raw_payload.get("mainAxNodes", []),
                oopif_trees=raw_payload.get("oopifTrees"),
                box_models=raw_payload.get("boxModels"),
                scan_ms=raw_payload.get("scanMs", 0.0),
            )
        else:
            snap = raw_payload

        win = snap.get("window", {})
        if is_l3_window(win):
            rendered = save_snapshot_and_render(
                state_dir, snap, diff_only=args.diff, max_inline=max_inline, query=query, interactive_only=interactive_only
            )
            audit.append("L3", "cu_cli", win.get("origin") or "chrome.exe", "browser_state", "REDACTED_L3", {})
            print(rendered)
            return 0

        takeover = detect_human_takeover(win.get("url", ""), win.get("title", ""), snap.get("elements", []))
        if takeover:
            set_paused_for_human(state_dir, takeover)
            audit.append("L1", "cu_cli", win.get("url") or "chrome.exe", "browser_state", "PAUSED_FOR_HUMAN", takeover)
            print(json.dumps({"ok": False, "status": "PAUSED_FOR_HUMAN", **takeover}, ensure_ascii=False))
            return 5

        rendered = save_snapshot_and_render(
            state_dir, snap, diff_only=args.diff, max_inline=max_inline, query=query, interactive_only=interactive_only
        )
        audit.append("L0", "cu_cli", win.get("origin") or "chrome.exe", "browser_state", "OK", {"hash": snap.get("treeHash")})
        print(rendered)
        return 0

    if not args.app and not args.hwnd:
        inc_shell = bool(getattr(args, "include_shell", False))
        ipc = _try_ipc(state_dir, "list-windows", {"includeShell": inc_shell})
        wins = json.loads(ipc["resultJson"]) if (ipc and ipc.get("ok")) else _run_engine(["list-windows", "--include-shell"] if inc_shell else ["list-windows"])
        if isinstance(wins, dict) and "error" in wins:
            print(json.dumps(wins, ensure_ascii=False))
            return 2
        masked = mask_l3_windows(wins if isinstance(wins, list) else [])
        nonce = secrets.token_hex(4)
        lines = [f"- {w.get('hwnd')} | {w.get('processName')} | dpi={w.get('dpi')} | {json.dumps(w.get('title', ''), ensure_ascii=False)}" for w in masked]
        audit.append("L0", "cu_cli", "desktop", "list-windows", "OK", {"count": len(masked)})
        print(wrap_untrusted_ui("\n".join(lines) if lines else "(no visible windows in this session)", nonce))
        return 0

    payload = {"app": args.app, "hwnd": args.hwnd, "scope": scope}
    ipc = _try_ipc(state_dir, "snapshot", payload)
    if ipc is not None:
        if ipc.get("ok"):
            snap = json.loads(ipc["resultJson"])
        else:
            err_obj = json.loads(ipc["resultJson"]) if ipc.get("resultJson") and ipc["resultJson"] != "{}" else {}
            st_code = str(err_obj.get("status") or "")
            if st_code in {"PIP_ISOLATION_VIOLATION", "PIP_SESSION_TAMPERED"}:
                print(json.dumps({"ok": False, "status": st_code, "detail": err_obj.get("error") or ipc.get("error")}, ensure_ascii=False))
                return 3
            cli_args = ["snapshot", "--scope", scope]
            if args.hwnd:
                cli_args += ["--hwnd", args.hwnd]
            if args.app:
                cli_args += ["--app", args.app]
            snap = _run_engine(cli_args)
    else:
        cli_args = ["snapshot", "--scope", scope]
        if args.hwnd:
            cli_args += ["--hwnd", args.hwnd]
        if args.app:
            cli_args += ["--app", args.app]
        snap = _run_engine(cli_args)

    if "error" in snap and not snap.get("window"):
        print(json.dumps(snap, ensure_ascii=False))
        return 2

    snap_win = snap.get("window") or {}
    pip_ok, pip_status, pip_detail = validate_pip_window_py(state_dir, snap_win.get("hwnd"), snap_win.get("pid"))
    if not pip_ok:
        audit.append("L2", "cu_cli", str(snap_win.get("hwnd") or ""), "state", pip_status, {"detail": pip_detail})
        print(json.dumps({"ok": False, "status": pip_status, "detail": pip_detail}, ensure_ascii=False))
        return 3

    force_vision = bool(getattr(args, "vision", False) or getattr(args, "som", False))
    trig, trig_reason = should_trigger_tier2(snap, force_vision=force_vision)
    if trig:
        snap = _capture_and_fuse_tier2(state_dir, snap, trig_reason, render_som=bool(getattr(args, "som", False)))

    rendered = save_snapshot_and_render(
        state_dir, snap, diff_only=args.diff, max_inline=max_inline, query=query, interactive_only=interactive_only
    )
    audit.append(
        "L0",
        "cu_cli",
        snap.get("window", {}).get("processName", "unknown"),
        "state",
        "OK",
        {"hash": snap.get("treeHash"), "vision": bool(snap.get("visionTriggered"))},
    )
    print(rendered)
    return 0


def capture_post_action_state(
    state_dir: Path,
    hwnd: Optional[str] = None,
    app: Optional[str] = None,
    diff_only: bool = False,
    scope: str = "content",
    max_inline: int = 80,
    query: Optional[str] = None,
    interactive_only: bool = False,
    browser_tab_id: Optional[int] = None,
    use_latest_if_missing: bool = True,
) -> Optional[str]:
    """Capture and render compact post-action snapshot for single-turn act+observe flows."""
    try:
        latest_path = state_dir / "snapshots" / "latest.json"
        if use_latest_if_missing and not hwnd and not app and browser_tab_id is None and latest_path.exists():
            try:
                prev = json.loads(latest_path.read_text(encoding="utf-8-sig"))
                win = prev.get("window") or {}
                hwnd = win.get("hwnd") or None
                app = win.get("processName") or None
                if win.get("tabId") is not None:
                    browser_tab_id = int(win["tabId"])
            except Exception:
                pass

        if browser_tab_id is not None:
            ipc_b = _try_browser_ipc(state_dir, "browser_snapshot", {"tabId": browser_tab_id})
            if ipc_b and ipc_b.get("ok"):
                raw_payload = json.loads(ipc_b["resultJson"]) if ipc_b.get("resultJson") else ipc_b
                if "mainAxNodes" in raw_payload:
                    snap = normalize_cdp_snapshot(
                        raw_payload.get("tabInfo", {}),
                        raw_payload.get("mainAxNodes", []),
                        oopif_trees=raw_payload.get("oopifTrees"),
                        box_models=raw_payload.get("boxModels"),
                        scan_ms=raw_payload.get("scanMs", 0.0),
                    )
                else:
                    snap = raw_payload
                return save_snapshot_and_render(
                    state_dir,
                    snap,
                    diff_only=diff_only,
                    max_inline=max_inline,
                    query=query,
                    interactive_only=interactive_only,
                )

        ipc = _try_ipc(state_dir, "snapshot", {"app": app, "hwnd": hwnd, "scope": scope or "content"})
        if not ipc or not ipc.get("ok"):
            return None
        snap = json.loads(ipc["resultJson"])
        if "error" in snap and not snap.get("window"):
            return None
        snap_win = snap.get("window") or {}
        pip_ok, _, _ = validate_pip_window_py(state_dir, snap_win.get("hwnd"), snap_win.get("pid"))
        if not pip_ok:
            return None
        return save_snapshot_and_render(
            state_dir,
            snap,
            diff_only=diff_only,
            max_inline=max_inline,
            query=query,
            interactive_only=interactive_only,
        )
    except Exception:
        return None


def _safe_record_trace(
    state_dir: Path,
    pre_snap: Dict[str, Any],
    element: Dict[str, Any],
    action: str,
    val: Optional[str],
    policy_level: str,
    action_res: Dict[str, Any],
    post_snap: Optional[Dict[str, Any]],
) -> None:
    """Record verified non-L3 steps for future Skill Compiler mining without impacting execution."""
    if not action_res.get("ok") or policy_level == "L3":
        return
    try:
        TraceRecorder(state_dir).record_step(pre_snap, element, action, val, policy_level, action_res, post_snap)
    except Exception:
        pass


def _execute_single_action(state_dir: Path, audit: WormAuditLog, ref: str, action: str, val: Optional[str], approved: bool, require_fg: bool) -> Dict[str, Any]:
    paused = get_paused_for_human(state_dir)
    if paused is not None:
        return {
            "ok": False,
            "status": "PAUSED_FOR_HUMAN",
            "reason_code": paused.get("reason_code", "HUMAN_REQUIRED"),
            "detail": paused.get("detail", "Complete human step (Login/2FA/CAPTCHA) and run 'cu resume'."),
        }

    latest_path = state_dir / "snapshots" / "latest.json"
    if not latest_path.exists():
        return {"ok": False, "status": "NO_SNAPSHOT", "detail": "Run 'cu state' before 'cu act'."}

    snap = json.loads(latest_path.read_text(encoding="utf-8-sig"))
    if not _verify_snapshot_integrity(state_dir, snap):
        audit.append("L3", "cu_cli", "snapshot", action, "SNAPSHOT_TAMPERED", {"ref": ref})
        return {"ok": False, "status": "SNAPSHOT_TAMPERED", "detail": "latest.json HMAC verification failed. Re-run 'cu state'."}
    win = snap.get("window", {})
    if win.get("source") != "browser":
        pip_ok, pip_status, pip_detail = validate_pip_window_py(state_dir, win.get("hwnd"), win.get("pid"))
        if not pip_ok:
            audit.append("L2", "cu_cli", f"{win.get('processName')}:{ref}", action, pip_status, {"detail": pip_detail})
            return {"ok": False, "status": pip_status, "detail": pip_detail}
    el = _find_element_in_snapshot(snap, ref)
    if not el:
        return {"ok": False, "status": "REF_NOT_FOUND", "detail": f"Ref '{ref}' not in latest snapshot."}

    act_low = action.strip().lower()
    raw_semantic = str(val or "") if act_low in {"press_key", "hotkey", "type_text"} else f"{action} {val or ''}"
    level, reason = classify_action(win, el, action, raw_semantic, state_dir=state_dir)
    if level == "L3":
        audit.append("L3", "cu_cli", f"{win.get('processName')}:{ref}", action, "DENIED_L3", {"reason": reason})
        return {"ok": False, "status": "DENIED_L3", "detail": reason}

    if act_low in {"press_key", "hotkey"}:
        try:
            canon_val, _, _ = normalize_key_combo(val or "")
            val = canon_val
        except ValueError as exc:
            return {"ok": False, "status": "INVALID_KEY_SPEC", "detail": str(exc)}
    elif act_low == "type_text" and len(val or "") > 2048:
        return {"ok": False, "status": "TEXT_TOO_LONG", "detail": f"Text length {len(val or '')} exceeds max 2048."}

    if level == "L2" and not approved:
        audit.append("L2", "cu_cli", f"{win.get('processName')}:{ref}", action, "HALTED_L2_CONFIRM_REQUIRED", {"reason": reason})
        return {"ok": False, "status": "HALTED_L2_CONFIRM_REQUIRED", "detail": reason}

    if win.get("source") == "browser":
        hwnd_str = str(win.get("hwnd", "tab:0"))
        tab_id = int(hwnd_str.split(":", 1)[1]) if hwnd_str.startswith("tab:") else 0
        browser_req = {
            "tabId": tab_id,
            "frameId": el.get("frameId"),
            "sessionId": el.get("sessionId"),
            "backendDOMNodeId": el.get("backendDOMNodeId"),
            "automationId": el.get("automationId", ""),
            "expectedOrigin": el.get("origin") or win.get("origin") or "",
            "expectedControlType": el.get("controlType", ""),
            "expectedName": el.get("name", ""),
            "action": action,
            "value": val,
            "approved": bool(approved),
            "stateDir": str(state_dir),
        }
        ipc = _try_browser_ipc(state_dir, "browser_act", browser_req)
        if ipc and ipc.get("resultJson") and ipc["resultJson"] != "{}":
            res = json.loads(ipc["resultJson"])
        elif ipc:
            res = {"ok": bool(ipc.get("ok")), "status": ipc.get("status", "IPC_ERROR"), "detail": ipc.get("error")}
        else:
            res = {"ok": False, "status": "BROWSER_BRIDGE_UNAVAILABLE", "detail": "Browser Native Messaging bridge not connected."}

        post_snap = res.pop("postSnapshot", None)
        if post_snap and post_snap.get("window"):
            save_snapshot_and_render(state_dir, post_snap)
        audit.append(level, "cu_cli", f"chrome:{el.get('backendDOMNodeId') or ref}", action, res.get("status", "UNKNOWN"), {"origin": browser_req["expectedOrigin"]})
        _safe_record_trace(state_dir, snap, el, action, val, level, res, post_snap)
        return res

    if el.get("source") == "vision" or str(ref).startswith("v"):
        native_action = "invoke" if action == "click" else action
        vreq = {
            "hwnd": win.get("hwnd"),
            "expectedPid": win.get("pid"),
            "targetBounds": el.get("bounds", {"x": 0, "y": 0, "w": 0, "h": 0}),
            "expectedPatchHash": el.get("patchHash", ""),
            "action": native_action,
            "value": val,
            "elementName": el.get("name", ""),
            "requireForeground": require_fg,
            "stateDir": str(state_dir),
            "approved": bool(approved),
        }
        ipc = _try_ipc(state_dir, "vision_act", vreq)
        if ipc:
            res = json.loads(ipc["resultJson"]) if ipc.get("resultJson") and ipc["resultJson"] != "{}" else {"ok": False, "status": "IPC_ERROR", "detail": ipc.get("error")}
        else:
            req_file = state_dir / "last_vision_act_req.json"
            req_file.write_text(json.dumps(vreq), encoding="utf-8")
            res = _run_engine(["vision-act", "--request-json", str(req_file)])

        post_snap = res.pop("postSnapshot", None)
        if post_snap and post_snap.get("window"):
            # M9 Hardening: Re-fuse live vision state instead of blindly carrying forward stale vK refs.
            if snap.get("visionTriggered") and post_snap.get("window", {}).get("hwnd") == win.get("hwnd"):
                post_snap = _capture_and_fuse_tier2(state_dir, post_snap, "POST_VISION_ACTION_REFRESH", render_som=False)
            save_snapshot_and_render(state_dir, post_snap)

        audit.append(level, "cu_cli", f"{win.get('processName')}:{ref}", action, res.get("status", "UNKNOWN"), {"pre": res.get("preHash"), "post": res.get("postHash"), "vision": True})
        _safe_record_trace(state_dir, snap, el, action, val, level, res, post_snap)
        return res

    native_action = action.strip().lower()
    req = {
        "hwnd": win.get("hwnd"),
        "expectedPid": win.get("pid"),
        "expectedControlType": el.get("controlType", ""),
        "expectedAutomationId": el.get("automationId", ""),
        "expectedName": el.get("name", ""),
        "expectedBounds": el.get("bounds", {"x": 0, "y": 0, "w": 0, "h": 0}),
        "action": native_action,
        "value": val,
        "requireForeground": require_fg,
        "stateDir": str(state_dir),
        "approved": bool(approved),
    }

    ipc = _try_ipc(state_dir, "act", req)
    if ipc:
        res = json.loads(ipc["resultJson"]) if ipc.get("resultJson") and ipc["resultJson"] != "{}" else {"ok": False, "status": "IPC_ERROR", "detail": ipc.get("error")}
    else:
        req_file = state_dir / "last_act_req.json"
        req_file.write_text(json.dumps(req), encoding="utf-8")
        res = _run_engine(["act", "--request-json", str(req_file)])

    post_snap = res.pop("postSnapshot", None)
    if post_snap and post_snap.get("window"):
        if snap.get("visionTriggered") and post_snap.get("window", {}).get("hwnd") == win.get("hwnd"):
            post_snap = _capture_and_fuse_tier2(state_dir, post_snap, "POST_UIA_ACTION_REFRESH", render_som=False)
        save_snapshot_and_render(state_dir, post_snap)

    audit.append(level, "cu_cli", f"{win.get('processName')}:{el.get('automationId') or ref}", action, res.get("status", "UNKNOWN"), {"pre": res.get("preHash"), "post": res.get("postHash")})
    _safe_record_trace(state_dir, snap, el, action, val, level, res, post_snap)
    return res


def _resolve_key_target_window(
    state_dir: Path,
    hwnd: Optional[str],
    app: Optional[str],
) -> tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], Optional[str]]:
    """Resolve target desktop window metadata (plus optional cached snapshot) for cu key."""
    latest_path = state_dir / "snapshots" / "latest.json"
    cached_snap: Optional[Dict[str, Any]] = None
    if latest_path.exists():
        try:
            loaded = json.loads(latest_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict) and _verify_snapshot_integrity(state_dir, loaded):
                cached_snap = loaded
        except Exception:
            cached_snap = None

    if cached_snap:
        cwin = cached_snap.get("window") or {}
        if not hwnd and not app and cwin.get("hwnd"):
            return cwin, cached_snap, None
        if hwnd and str(cwin.get("hwnd") or "").lower() == hwnd.strip().lower():
            return cwin, cached_snap, None

    ipc_w = _try_ipc(state_dir, "list-windows", {})
    wins = json.loads(ipc_w["resultJson"]) if (ipc_w and ipc_w.get("ok") and ipc_w.get("resultJson")) else _run_engine(["list-windows"])
    if isinstance(wins, list):
        matched_win: Optional[Dict[str, Any]] = None
        if hwnd:
            want = hwnd.strip().lower()
            for w in wins:
                if str(w.get("hwnd") or "").strip().lower() == want:
                    matched_win = w
                    break
            if matched_win is None:
                matched_win = {"hwnd": hwnd, "pid": 0, "processName": "", "title": ""}
        elif app:
            filt = app.strip().lower()
            for w in wins:
                if filt in str(w.get("processName") or "").lower() or filt in str(w.get("title") or "").lower():
                    matched_win = w
                    break
            if matched_win is None:
                return None, None, f"No visible window matching app='{app}'."

        if matched_win is not None:
            pre_for_win = (
                cached_snap
                if cached_snap and str((cached_snap.get("window") or {}).get("hwnd") or "").lower() == str(matched_win.get("hwnd") or "").lower()
                else None
            )
            return matched_win, pre_for_win, None

    snap_payload: Dict[str, Any] = {}
    if hwnd:
        snap_payload["hwnd"] = hwnd
    if app:
        snap_payload["app"] = app
    ipc_s = _try_ipc(state_dir, "snapshot", snap_payload)
    snap_res = json.loads(ipc_s["resultJson"]) if (ipc_s and ipc_s.get("ok") and ipc_s.get("resultJson")) else None
    if isinstance(snap_res, dict) and snap_res.get("window"):
        return snap_res["window"], snap_res, None
    return None, None, f"Target window not found (hwnd={hwnd}, app={app})."


def _execute_key_action(
    state_dir: Path,
    audit: WormAuditLog,
    keys_or_text: str,
    mode: str = "hotkey",
    hwnd: Optional[str] = None,
    app: Optional[str] = None,
    browser: bool = False,
    tab_id: Optional[int] = None,
    repeat: int = 1,
    interval_ms: int = 15,
    require_fg: bool = False,
    allow_activate: bool = True,
    approved: bool = False,
    settle_timeout_ms: int = 200,
    allow_global: bool = False,
) -> Dict[str, Any]:
    if (state_dir / "KILL_SWITCH").exists():
        return {"ok": False, "status": "KILLED_BY_USER", "detail": "KILL_SWITCH file is active."}
    paused = get_paused_for_human(state_dir)
    if paused is not None:
        return {
            "ok": False,
            "status": "PAUSED_FOR_HUMAN",
            "reason_code": paused.get("reason_code", "HUMAN_REQUIRED"),
            "detail": paused.get("detail", "Complete human step (Login/2FA/CAPTCHA) and run 'cu resume'."),
        }

    norm_mode = (mode or "hotkey").strip().lower()
    if norm_mode == "key":
        norm_mode = "hotkey"
    if norm_mode not in {"hotkey", "press_key", "type_text"}:
        return {"ok": False, "status": "UNSUPPORTED_ACTION", "detail": f"Unsupported keyboard mode '{mode}'."}

    raw_val = "" if keys_or_text is None else str(keys_or_text)
    if norm_mode in {"hotkey", "press_key"}:
        try:
            canon_val, _, _ = normalize_key_combo(raw_val)
        except ValueError as exc:
            return {"ok": False, "status": "INVALID_KEY_SPEC", "detail": str(exc)}
    else:
        if len(raw_val) > 2048:
            return {"ok": False, "status": "TEXT_TOO_LONG", "detail": f"Text length {len(raw_val)} exceeds max 2048."}
        canon_val = raw_val

    reps = max(1, min(20, int(repeat or 1)))
    gap_ms = max(0, min(500, int(interval_ms if interval_ms is not None else 15)))

    latest_path = state_dir / "snapshots" / "latest.json"
    cached_snap: Optional[Dict[str, Any]] = None
    if latest_path.exists():
        try:
            loaded = json.loads(latest_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict) and _verify_snapshot_integrity(state_dir, loaded):
                cached_snap = loaded
        except Exception:
            cached_snap = None

    use_browser = bool(browser or tab_id is not None)
    if not use_browser and not hwnd and not app and cached_snap:
        if (cached_snap.get("window") or {}).get("source") == "browser":
            use_browser = True

    if use_browser:
        bwin = (cached_snap or {}).get("window") or {"source": "browser", "processName": "chrome.exe"}
        level, reason = classify_action(bwin, None, norm_mode, canon_val, state_dir=state_dir)
        if level == "L3":
            audit.append("L3", "cu_cli", "chrome:key", norm_mode, "DENIED_L3", {"reason": reason})
            return {"ok": False, "status": "DENIED_L3", "detail": reason}
        if level == "L2" and not approved:
            audit.append("L2", "cu_cli", "chrome:key", norm_mode, "HALTED_L2_CONFIRM_REQUIRED", {"reason": reason})
            return {"ok": False, "status": "HALTED_L2_CONFIRM_REQUIRED", "detail": reason}

        hwnd_str = str(bwin.get("hwnd") or "tab:0")
        resolved_tab = int(tab_id) if tab_id is not None else (int(hwnd_str.split(":", 1)[1]) if hwnd_str.startswith("tab:") else 0)
        breq = {
            "tabId": resolved_tab,
            "expectedOrigin": bwin.get("origin") or "",
            "mode": norm_mode,
            "keys": canon_val,
            "repeat": reps,
            "approved": bool(approved),
            "stateDir": str(state_dir),
        }
        ipc = _try_browser_ipc(state_dir, "browser_key", breq)
        if ipc and ipc.get("resultJson") and ipc["resultJson"] != "{}":
            res = json.loads(ipc["resultJson"])
        elif ipc:
            res = {"ok": bool(ipc.get("ok")), "status": ipc.get("status", "IPC_ERROR"), "detail": ipc.get("error")}
        else:
            res = {"ok": False, "status": "BROWSER_BRIDGE_UNAVAILABLE", "detail": "Browser Native Messaging bridge not connected."}

        audit.append(level, "cu_cli", f"chrome:tab:{resolved_tab}", norm_mode, res.get("status", "UNKNOWN"), {"keys": canon_val if level != "L3" else "[REDACTED]"})
        if res.get("ok") and cached_snap:
            win_el = {
                "controlType": "Window",
                "automationId": "",
                "name": bwin.get("title", ""),
                "bounds": bwin.get("bounds", {}),
            }
            _safe_record_trace(state_dir, cached_snap, win_el, norm_mode, canon_val, level, res, res.get("postSnapshot"))
        return res

    if allow_global and not hwnd and not app and norm_mode in {"hotkey", "press_key"}:
        level, reason = classify_action(None, None, norm_mode, canon_val, state_dir=state_dir)
        if level == "L3":
            audit.append("L3", "cu_cli", "desktop:global_key", norm_mode, "DENIED_L3", {"reason": reason})
            return {"ok": False, "status": "DENIED_L3", "detail": reason}
        if level == "L2" and not approved:
            audit.append("L2", "cu_cli", "desktop:global_key", norm_mode, "HALTED_L2_CONFIRM_REQUIRED", {"reason": reason})
            return {"ok": False, "status": "HALTED_L2_CONFIRM_REQUIRED", "detail": reason}

        kreq = {
            "hwnd": "",
            "expectedPid": 0,
            "mode": norm_mode,
            "keysOrText": canon_val,
            "repeat": reps,
            "intervalMs": gap_ms,
            "requireForeground": False,
            "allowActivate": False,
            "stateDir": str(state_dir),
            "settleTimeoutMs": 0,
            "approved": bool(approved),
            "allowGlobal": True,
        }
        ipc = _try_ipc(state_dir, "key_act", kreq)
        if ipc:
            res = json.loads(ipc["resultJson"]) if ipc.get("resultJson") and ipc["resultJson"] != "{}" else {"ok": False, "status": "IPC_ERROR", "detail": ipc.get("error")}
        else:
            req_file = state_dir / "last_key_act_req.json"
            req_file.write_text(json.dumps(kreq), encoding="utf-8")
            res = _run_engine(["key-act", "--request-json", str(req_file)])
        audit.append(level, "cu_cli", "desktop:global_key", norm_mode, res.get("status", "UNKNOWN"), {"keys": canon_val})
        return res

    win, pre_snap, win_err = _resolve_key_target_window(state_dir, hwnd, app)
    if win_err or win is None:
        if not hwnd and not app and norm_mode in {"hotkey", "press_key"}:
            return _execute_key_action(
                state_dir=state_dir,
                audit=audit,
                keys_or_text=keys_or_text,
                mode=norm_mode,
                repeat=reps,
                interval_ms=gap_ms,
                approved=approved,
                settle_timeout_ms=0,
                allow_global=True,
            )
        return {"ok": False, "status": "WINDOW_NOT_FOUND", "detail": win_err or "Target window not found."}

    pip_ok, pip_status, pip_detail = validate_pip_window_py(state_dir, win.get("hwnd"), win.get("pid"))
    if not pip_ok:
        audit.append("L2", "cu_cli", f"{win.get('processName')}:key", norm_mode, pip_status, {"detail": pip_detail})
        return {"ok": False, "status": pip_status, "detail": pip_detail}

    level, reason = classify_action(win, None, norm_mode, canon_val, state_dir=state_dir)
    if level == "L3":
        audit.append("L3", "cu_cli", f"{win.get('processName')}:key", norm_mode, "DENIED_L3", {"reason": reason})
        return {"ok": False, "status": "DENIED_L3", "detail": reason}
    if level == "L2" and not approved:
        audit.append("L2", "cu_cli", f"{win.get('processName')}:key", norm_mode, "HALTED_L2_CONFIRM_REQUIRED", {"reason": reason})
        return {"ok": False, "status": "HALTED_L2_CONFIRM_REQUIRED", "detail": reason}

    kreq = {
        "hwnd": win.get("hwnd"),
        "expectedPid": int(win.get("pid") or 0),
        "mode": norm_mode,
        "keysOrText": canon_val,
        "repeat": reps,
        "intervalMs": gap_ms,
        "requireForeground": bool(require_fg),
        "allowActivate": bool(allow_activate),
        "stateDir": str(state_dir),
        "settleTimeoutMs": int(settle_timeout_ms),
        "approved": bool(approved),
    }

    ipc = _try_ipc(state_dir, "key_act", kreq)
    if ipc:
        res = json.loads(ipc["resultJson"]) if ipc.get("resultJson") and ipc["resultJson"] != "{}" else {"ok": False, "status": "IPC_ERROR", "detail": ipc.get("error")}
    else:
        req_file = state_dir / "last_key_act_req.json"
        req_file.write_text(json.dumps(kreq), encoding="utf-8")
        res = _run_engine(["key-act", "--request-json", str(req_file)])

    post_snap = res.pop("postSnapshot", None)
    if post_snap and post_snap.get("window"):
        if pre_snap and pre_snap.get("visionTriggered") and post_snap.get("window", {}).get("hwnd") == win.get("hwnd"):
            post_snap = _capture_and_fuse_tier2(state_dir, post_snap, "POST_KEY_ACTION_REFRESH", render_som=False)
        save_snapshot_and_render(state_dir, post_snap)

    audit.append(
        level,
        "cu_cli",
        f"{win.get('processName') or 'window'}:{win.get('hwnd')}",
        norm_mode,
        res.get("status", "UNKNOWN"),
        {"pre": res.get("preHash"), "post": res.get("postHash")},
    )
    if res.get("ok"):
        trace_pre = pre_snap if (pre_snap and pre_snap.get("window")) else {"window": win, "elements": []}
        win_el = {
            "controlType": "Window",
            "automationId": "",
            "name": win.get("title", ""),
            "bounds": win.get("bounds", {}),
        }
        _safe_record_trace(state_dir, trace_pre, win_el, norm_mode, canon_val, level, res, post_snap)
    return res


def _execute_mouse_action(
    state_dir: Path,
    audit: WormAuditLog,
    action: str,
    x: int,
    y: int,
    end_x: int = 0,
    end_y: int = 0,
    delta: int = 0,
    horizontal: bool = False,
    steps: int = 10,
    hwnd: Optional[str] = None,
    require_fg: bool = False,
    approved: bool = False,
) -> Dict[str, Any]:
    if (state_dir / "KILL_SWITCH").exists():
        return {"ok": False, "status": "KILLED_BY_USER", "detail": "KILL_SWITCH file is active."}
    paused = get_paused_for_human(state_dir)
    if paused is not None:
        return {
            "ok": False,
            "status": "PAUSED_FOR_HUMAN",
            "reason_code": paused.get("reason_code", "HUMAN_REQUIRED"),
            "detail": paused.get("detail", "Complete human step (Login/2FA/CAPTCHA) and run 'cu resume'."),
        }

    act_low = (action or "").strip().lower()
    if act_low not in {"move", "hover", "click", "left_click", "right_click", "double_click", "middle_click", "drag", "scroll"}:
        return {"ok": False, "status": "UNSUPPORTED_ACTION", "detail": f"Unsupported mouse action '{action}'."}

    level, reason = classify_mouse_action(act_low, window_info=None, state_dir=state_dir)
    mreq = {
        "action": act_low,
        "x": int(x),
        "y": int(y),
        "endX": int(end_x),
        "endY": int(end_y),
        "delta": int(delta),
        "horizontal": bool(horizontal),
        "steps": max(2, min(30, int(steps or 10))),
        "hwnd": hwnd,
        "expectedPid": 0,
        "requireForeground": bool(require_fg),
        "stateDir": str(state_dir),
        "settleTimeoutMs": 800,
        "approved": bool(approved),
    }
    ipc = _try_ipc(state_dir, "mouse_act", mreq)
    if ipc:
        res = json.loads(ipc["resultJson"]) if ipc.get("resultJson") and ipc["resultJson"] != "{}" else {"ok": False, "status": "IPC_ERROR", "detail": ipc.get("error")}
    else:
        req_file = state_dir / "last_mouse_act_req.json"
        req_file.write_text(json.dumps(mreq), encoding="utf-8")
        res = _run_engine(["mouse-act", "--request-json", str(req_file)])

    audit_lvl = "L3" if res.get("status") == "DENIED_L3" else level
    audit.append(audit_lvl, "cu_cli", f"mouse:({x},{y})", act_low, res.get("status", "UNKNOWN"), {"end": [end_x, end_y], "delta": delta})
    return res


def _execute_launch_action(
    state_dir: Path,
    audit: WormAuditLog,
    target: str,
    args_str: Optional[str] = None,
    working_dir: Optional[str] = None,
    approved: bool = False,
) -> Dict[str, Any]:
    if (state_dir / "KILL_SWITCH").exists():
        return {"ok": False, "status": "KILLED_BY_USER", "detail": "KILL_SWITCH file is active."}
    paused = get_paused_for_human(state_dir)
    if paused is not None:
        return {
            "ok": False,
            "status": "PAUSED_FOR_HUMAN",
            "reason_code": paused.get("reason_code", "HUMAN_REQUIRED"),
            "detail": paused.get("detail", "Complete human step (Login/2FA/CAPTCHA) and run 'cu resume'."),
        }

    level, reason = classify_launch_action(target, args_str, state_dir=state_dir)
    if level == "L3":
        audit.append("L3", "cu_cli", f"launch:{target}", "launch", "DENIED_L3", {"reason": reason})
        return {"ok": False, "status": "DENIED_L3", "detail": reason}
    if level == "L2" and not approved:
        audit.append("L2", "cu_cli", f"launch:{target}", "launch", "HALTED_L2_CONFIRM_REQUIRED", {"reason": reason})
        return {"ok": False, "status": "HALTED_L2_CONFIRM_REQUIRED", "detail": reason}

    lreq = {
        "target": target,
        "args": args_str,
        "workingDir": working_dir,
        "stateDir": str(state_dir),
        "approved": bool(approved),
    }
    ipc = _try_ipc(state_dir, "launch", lreq)
    if ipc:
        res = json.loads(ipc["resultJson"]) if ipc.get("resultJson") and ipc["resultJson"] != "{}" else {"ok": False, "status": "IPC_ERROR", "detail": ipc.get("error")}
    else:
        req_file = state_dir / "last_launch_req.json"
        req_file.write_text(json.dumps(lreq), encoding="utf-8")
        res = _run_engine(["launch", "--request-json", str(req_file)])

    audit.append(level, "cu_cli", f"launch:{target}", "launch", res.get("status", "UNKNOWN"), {"pid": res.get("pid")})
    return res


def cmd_mouse(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    res = _execute_mouse_action(
        state_dir=state_dir,
        audit=audit,
        action=args.mouse_action,
        x=args.x,
        y=args.y,
        end_x=args.end_x,
        end_y=args.end_y,
        delta=args.delta,
        horizontal=bool(args.horizontal),
        steps=args.steps,
        hwnd=args.hwnd,
        require_fg=bool(args.require_foreground),
        approved=bool(args.approved),
    )
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 3


def cmd_launch(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    res = _execute_launch_action(
        state_dir=state_dir,
        audit=audit,
        target=args.target,
        args_str=args.args,
        working_dir=args.working_dir,
        approved=bool(args.approved),
    )
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 3


def cmd_key(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    res = _execute_key_action(
        state_dir=state_dir,
        audit=audit,
        keys_or_text=args.keys,
        mode=args.mode,
        hwnd=args.hwnd,
        app=args.app,
        browser=args.browser,
        tab_id=args.tab_id,
        repeat=args.repeat,
        interval_ms=args.interval_ms,
        require_fg=args.require_foreground,
        allow_activate=not args.no_activate,
        approved=args.approved,
        allow_global=bool(getattr(args, "global_hotkey", False)),
    )
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 3


def cmd_act(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    res = _execute_single_action(state_dir, audit, args.ref, args.action, args.val, args.approved, args.require_foreground)
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 3


def cmd_batch(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    steps = json.loads(Path(args.file).read_text(encoding="utf-8"))
    if not isinstance(steps, list) or not (1 <= len(steps) <= 5) or any(not isinstance(s, dict) for s in steps):
        print(json.dumps({"ok": False, "status": "INVALID_BATCH", "detail": "Batch must be a list of 1..5 step objects."}))
        return 1

    latest_path = state_dir / "snapshots" / "latest.json"
    initial_refs: Dict[str, tuple[str, str, str]] = {}
    batch_initial_ocr: set[str] = set()
    if latest_path.exists():
        try:
            init_snap = json.loads(latest_path.read_text(encoding="utf-8-sig"))
            batch_initial_ocr = {str(t).lower() for t in init_snap.get("ocrPhrases", [])}
            for e in init_snap.get("elements", []):
                rid = e.get("refId")
                if rid:
                    initial_refs[rid] = (
                        str(e.get("controlType") or ""),
                        str(e.get("automationId") or ""),
                        str(e.get("name") or ""),
                    )
        except Exception:
            initial_refs = {}
            batch_initial_ocr = set()

    results = []
    for idx, step in enumerate(steps):
        if "wait_for" in step:
            if not latest_path.exists():
                results.append({"step": idx, "ok": False, "status": "NO_SNAPSHOT"})
                break
            cur_snap = json.loads(latest_path.read_text(encoding="utf-8-sig"))
            win = cur_snap.get("window", {})
            pred = step["wait_for"]
            ocr_target = (pred.get("ocrContains") or pred.get("visionNameContains") or "").strip()
            if ocr_target:
                timeout_ms = max(200, min(int(pred.get("timeoutMs", 2500)), 15000))
                only_new = bool(pred.get("onlyNew", False))
                prior_ocr = batch_initial_ocr if batch_initial_ocr else {str(t).lower() for t in cur_snap.get("ocrPhrases", [])}
                deadline = time.time() + (timeout_ms / 1000.0)
                matched_snap = None
                t_wait = time.perf_counter()
                while True:
                    hwnd_str = str(win.get("hwnd") or "")
                    ipc_s = _try_ipc(state_dir, "snapshot", {"hwnd": hwnd_str})
                    base_snap = json.loads(ipc_s["resultJson"]) if (ipc_s and ipc_s.get("ok")) else _run_engine(["snapshot", "--hwnd", hwnd_str])
                    if base_snap.get("window"):
                        fused_w = _capture_and_fuse_tier2(state_dir, base_snap, "BATCH_WAIT_FOR_OCR", render_som=False)
                        needle = ocr_target.lower()
                        # M8 Hardening: Match ONLY genuine OCR/Vision outputs (not plain UIA TextBlocks).
                        vision_texts = [str(t) for t in fused_w.get("ocrPhrases", [])] + [
                            str(el.get("name") or "")
                            for el in fused_w.get("elements", [])
                            if el.get("source") == "vision" or el.get("ocrEnriched")
                        ]
                        matched_texts = [t for t in vision_texts if needle in t.lower()]
                        if only_new:
                            matched_texts = [t for t in matched_texts if t.lower() not in prior_ocr]
                        if matched_texts:
                            matched_snap = fused_w
                            break
                    if time.time() >= deadline:
                        break
                    time.sleep(0.08)
                elapsed_w = round((time.perf_counter() - t_wait) * 1000.0, 2)
                if matched_snap is not None:
                    save_snapshot_and_render(state_dir, matched_snap)
                    results.append({"step": idx, "ok": True, "status": "WAIT_SATISFIED", "elapsedMs": elapsed_w, "detail": f"Matched OCR/Vision '{ocr_target}'."})
                    continue
                results.append({"step": idx, "ok": False, "status": "WAIT_TIMEOUT", "elapsedMs": elapsed_w, "detail": f"Vision wait_for timed out waiting for '{ocr_target}'."})
                break

            ipc = _try_ipc(state_dir, "wait_for", {"hwnd": win.get("hwnd"), "predicate": pred})
            if ipc:
                wres = json.loads(ipc["resultJson"])
            else:
                pf = state_dir / "last_wait_pred.json"
                pf.write_text(json.dumps(pred), encoding="utf-8")
                wres = _run_engine(["wait-for", "--hwnd", str(win.get("hwnd")), "--predicate-json", str(pf)])
            post_snap = wres.pop("postSnapshot", None)
            if post_snap and post_snap.get("window"):
                if cur_snap.get("visionTriggered") and post_snap.get("window", {}).get("hwnd") == win.get("hwnd"):
                    post_snap = _capture_and_fuse_tier2(state_dir, post_snap, "POST_WAIT_REFRESH", render_som=False)
                save_snapshot_and_render(state_dir, post_snap)
            results.append({"step": idx, **wres})
            if not wres.get("ok"):
                break
            continue

        if "key" in step:
            res = _execute_key_action(
                state_dir=state_dir,
                audit=audit,
                keys_or_text=str(step["key"]),
                mode=str(step.get("mode") or "hotkey"),
                hwnd=step.get("hwnd"),
                app=step.get("app"),
                browser=bool(step.get("browser", False)),
                tab_id=step.get("tab_id"),
                repeat=int(step.get("repeat", 1)),
                interval_ms=int(step.get("interval_ms", 15)),
                require_fg=bool(step.get("require_foreground", False)),
                allow_activate=not bool(step.get("no_activate", False)),
                approved=args.approved,
            )
            results.append({"step": idx, **res})
            if not res.get("ok") or res.get("status") == "BLOCKED_MODAL":
                break
            continue

        ref_id = step.get("ref", "")
        if idx > 0 and ref_id in initial_refs and latest_path.exists():
            cur_snap = json.loads(latest_path.read_text(encoding="utf-8-sig"))
            cur_el = _find_element_in_snapshot(cur_snap, ref_id)
            cur_id = (
                str(cur_el.get("controlType") or ""),
                str(cur_el.get("automationId") or ""),
                str(cur_el.get("name") or ""),
            ) if cur_el else None
            if cur_id != initial_refs[ref_id]:
                results.append({
                    "step": idx,
                    "ok": False,
                    "status": "TOCTOU_BATCH_REF_MUTATED",
                    "detail": f"Ref '{ref_id}' mutated from {initial_refs[ref_id]} to {cur_id}.",
                })
                break

        res = _execute_single_action(
            state_dir,
            audit,
            ref_id,
            step["action"],
            step.get("val"),
            args.approved,
            step.get("require_foreground", False),
        )
        results.append({"step": idx, **res})
        if not res.get("ok") or res.get("status") == "BLOCKED_MODAL":
            break

    overall_ok = all(r.get("ok") for r in results) and len(results) == len(steps)
    print(json.dumps({"ok": overall_ok, "completed_steps": len(results), "results": results}, ensure_ascii=False))
    return 0 if overall_ok else 3


def cmd_tier0(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    sub = args.tier0_cmd
    level, reason = classify_action(None, None, sub, f"{sub} {' '.join(args.rest)}", state_dir=state_dir)
    if level == "L3":
        audit.append("L3", "cu_cli", "tier0", sub, "DENIED_L3", {"reason": reason})
        print(json.dumps({"ok": False, "status": "DENIED_L3", "detail": reason}))
        return 3

    if sub == "fs-list":
        res = tier0.fs_list(args.rest[0] if args.rest else ".", state_dir=state_dir)
    elif sub == "fs-read":
        res = tier0.fs_read(args.rest[0], state_dir=state_dir)
    elif sub == "csv-summary":
        res = tier0.csv_summary(args.rest[0], state_dir=state_dir)
    elif sub == "com-probe":
        res = tier0.com_probe(args.rest[0])
    else:
        res = {"ok": False, "status": "UNKNOWN_TIER0", "detail": sub}

    audit.append(level, "cu_cli", "tier0", sub, res.get("status", "OK"), {"args": args.rest})
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 2


def cmd_kill(_args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    payload = json.dumps({"source": "cli", "reason": "USER_CLI_KILL", "ts": time.time()}, separators=(",", ":"))
    (state_dir / "KILL_SWITCH").write_text(payload, encoding="utf-8")
    audit.append("L1", "cu_cli", "system", "kill", "KILL_SWITCH_ACTIVE", {})
    print(json.dumps({"ok": True, "status": "KILL_SWITCH_ACTIVE"}))
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    reset_kill = bool(getattr(args, "reset_kill", False))
    kf = state_dir / "KILL_SWITCH"
    if kf.exists():
        is_watchdog_latch = False
        try:
            kdata = json.loads(kf.read_text(encoding="utf-8-sig"))
            if isinstance(kdata, dict) and kdata.get("source") == "watchdog":
                is_watchdog_latch = True
        except Exception:
            is_watchdog_latch = False

        if is_watchdog_latch and not reset_kill:
            audit.append("L2", "cu_cli", "system", "resume", "WATCHDOG_LATCH_LOCKED", {})
            print(json.dumps({
                "ok": False,
                "status": "WATCHDOG_LATCH_LOCKED",
                "detail": "Emergency Watchdog KILL_SWITCH latch is active. Run 'cu resume --reset-kill' after verifying safety.",
            }, ensure_ascii=False))
            return 3
        kf.unlink()

    clear_paused_for_human(state_dir)
    audit.append("L1", "cu_cli", "system", "resume", "RESUMED", {"resetKill": reset_kill})
    print(json.dumps({"ok": True, "status": "RESUMED", "resetKill": reset_kill}))
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    profile = load_policy_profile(state_dir)
    kf = state_dir / "KILL_SWITCH"
    kill_info: Any = None
    if kf.exists():
        raw_k = kf.read_text(encoding="utf-8-sig").strip()
        try:
            kill_info = json.loads(raw_k)
        except Exception:
            kill_info = {"source": "legacy", "raw": raw_k}

    wd_pid_f = state_dir / "watchdog.pid"
    dm_pid_f = state_dir / "daemon.pid"
    out = {
        "ok": True,
        "policyProfile": profile,
        "watchdogPid": int(wd_pid_f.read_text(encoding="utf-8-sig").strip()) if wd_pid_f.exists() else None,
        "daemonPid": int(dm_pid_f.read_text(encoding="utf-8-sig").strip()) if dm_pid_f.exists() else None,
        "killSwitchActive": kf.exists(),
        "killSwitch": kill_info,
        "pausedForHuman": get_paused_for_human(state_dir),
        "tokenSummary": compact_summary(state_dir),
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_metrics(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    since_h = getattr(args, "since_hours", None)
    if getattr(args, "dashboard", False):
        out_p = Path(args.out) if getattr(args, "out", None) else None
        res = render_dashboard_html(state_dir, out_path=out_p, limit=args.limit, since_hours=since_h)
        if getattr(args, "open", False) and res.get("ok"):
            import webbrowser
            webbrowser.open(Path(res["dashboardPath"]).as_uri())
            res["openedInBrowser"] = True
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 3
    res = summarize_metrics(state_dir, limit=args.limit, since_hours=since_h)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    if args.verify:
        res = audit.verify_chain()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("ok") else 4
    rows = audit.list_recent(limit=args.limit)
    print(json.dumps({"ok": True, "entries": rows}, ensure_ascii=False, indent=2))
    return 0


def cmd_crop(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    rect = None
    if args.rect:
        try:
            rect = parse_rect_arg(args.rect)
        except ValueError as ex:
            print(json.dumps({"ok": False, "status": "INVALID_RECT", "detail": str(ex)}))
            return 1

    res = crop_roi(
        state_dir=state_dir,
        ref=args.ref,
        rect=rect,
        pad=args.pad,
        max_dim=args.max_dim,
        out_path=args.out,
        hwnd=args.hwnd,
        app=args.app,
        ipc_caller=_try_ipc,
        engine_caller=_run_engine,
    )
    level = "L3" if res.get("status") == "DENIED_L3" else "L0"
    audit.append(level, "cu_cli", args.ref or args.rect or "window", "crop", res.get("status", "UNKNOWN"), {"pad": args.pad, "maxDim": args.max_dim})
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 3


def _vision_heal_snapshot(state_dir: Path, hwnd: str) -> Optional[Dict[str, Any]]:
    ipc = _try_ipc(state_dir, "snapshot", {"hwnd": hwnd})
    base = json.loads(ipc["resultJson"]) if (ipc and ipc.get("ok")) else _run_engine(["snapshot", "--hwnd", hwnd])
    if not isinstance(base, dict) or not base.get("window"):
        return None
    return _capture_and_fuse_tier2(state_dir, base, "SKILL_SELF_HEAL_VISION", render_som=False)


def cmd_skill(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    sub = args.skill_cmd

    if sub == "trace-start":
        res = TraceRecorder(state_dir).start_trace(label=args.name or "")
        print(json.dumps(res, ensure_ascii=False))
        return 0

    if sub == "trace-end":
        res = TraceRecorder(state_dir).end_trace()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("ok") else 2

    if sub == "list":
        skills = SkillStore(state_dir).list_skills()
        print(json.dumps({"ok": True, "skills": skills}, ensure_ascii=False, indent=2))
        return 0

    if sub == "show":
        try:
            sk = SkillStore(state_dir).load(args.skill_id, verify_hmac=True)
            print(json.dumps({"ok": True, "skill": sk}, ensure_ascii=False, indent=2))
            return 0
        except SkillTamperedError as exc:
            print(json.dumps({"ok": False, "status": "SKILL_TAMPERED", "detail": exc.detail}, ensure_ascii=False))
            return 4
        except (FileNotFoundError, ValueError) as exc:
            print(json.dumps({"ok": False, "status": "SKILL_NOT_FOUND", "detail": str(exc)}, ensure_ascii=False))
            return 2

    if sub == "delete":
        try:
            deleted = SkillStore(state_dir).delete(args.skill_id)
            audit.append("L2", "cu_cli", args.skill_id, "skill_delete", "OK" if deleted else "NOT_FOUND", {})
            print(json.dumps({"ok": deleted, "status": "DELETED" if deleted else "SKILL_NOT_FOUND", "skillId": args.skill_id}))
            return 0 if deleted else 2
        except ValueError as exc:
            print(json.dumps({"ok": False, "status": "INVALID_SKILL_ID", "detail": str(exc)}))
            return 1

    if sub == "mine":
        res = mine_compilable_skills(state_dir, min_runs=args.min_runs)
        audit.append("L1", "cu_cli", "skills", "skill_mine", res.get("status", "MINED"), {"compiled": len(res.get("compiled", []))})
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if sub == "compile":
        rec = TraceRecorder(state_dir)
        if args.trace_ids:
            ids = [t.strip() for t in str(args.trace_ids).split(",") if t.strip()]
            traces = rec.get_traces_by_ids(ids, include_active=True)
        else:
            all_tr = rec.list_traces(include_active=True)
            traces = all_tr[-2:] if len(all_tr) >= 2 else all_tr
        skill_id = args.name or (f"skill_{int(time.time())}")
        try:
            skill = compile_skill_from_traces(skill_id, traces, description=args.desc or "")
            path = SkillStore(state_dir).save(skill)
            audit.append("L1", "cu_cli", skill["skillId"], "skill_compile", "OK", {"traces": skill["compiledFromTraces"]})
            print(json.dumps({"ok": True, "status": "COMPILED", "path": str(path), "skill": skill}, ensure_ascii=False, indent=2))
            return 0
        except (SkillCompilationError, ValueError) as exc:
            code = getattr(exc, "code", "COMPILE_FAILED")
            detail = getattr(exc, "detail", str(exc))
            audit.append("L1", "cu_cli", skill_id, "skill_compile", code, {"detail": detail})
            print(json.dumps({"ok": False, "status": code, "detail": detail}, ensure_ascii=False))
            return 3

    if sub == "run":
        parsed_args: Any = []
        if args.args:
            try:
                parsed_args = json.loads(args.args)
            except json.JSONDecodeError as exc:
                print(json.dumps({"ok": False, "status": "INVALID_ARGS", "detail": f"Invalid --args JSON: {exc}"}))
                return 1
        res = run_compiled_skill(
            state_dir=state_dir,
            skill_id=args.skill_id,
            args=parsed_args,
            hwnd=args.hwnd,
            app=args.app,
            approved=args.approved,
            require_fg=args.require_foreground,
            ipc_caller=_try_ipc,
            browser_ipc_caller=_try_browser_ipc,
            engine_caller=_run_engine,
            audit=audit,
            vision_fuse_fn=_vision_heal_snapshot,
        )
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("ok") else 3

    print(json.dumps({"ok": False, "status": "UNKNOWN_SKILL_CMD"}))
    return 1


def cmd_pip(args: argparse.Namespace) -> int:
    state_dir = get_state_dir()
    audit = WormAuditLog(state_dir)
    sub = args.pip_cmd
    launch_args: List[str] = []
    if sub == "launch" and getattr(args, "args", None):
        try:
            raw_a = json.loads(args.args)
            if not isinstance(raw_a, list):
                print(json.dumps({"ok": False, "status": "INVALID_ARGS", "detail": "--args must be a JSON array."}))
                return 1
            launch_args = [str(x) for x in raw_a]
        except json.JSONDecodeError as exc:
            print(json.dumps({"ok": False, "status": "INVALID_ARGS", "detail": f"Invalid --args JSON: {exc}"}))
            return 1

    res = pip_command(
        state_dir=state_dir,
        action=sub,
        hwnd=getattr(args, "hwnd", None),
        app=getattr(args, "app", None),
        executable=getattr(args, "exe", None),
        args=launch_args,
        mode=getattr(args, "mode", None),
        kill_apps=bool(getattr(args, "kill_apps", False)),
        ipc_caller=_try_ipc,
        engine_caller=_run_engine,
    )
    audit.append("L1", "cu_cli", "pip", f"pip_{sub}", res.get("status", "UNKNOWN"), {"detail": res.get("detail")})
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 3


def main() -> int:
    parser = argparse.ArgumentParser(prog="cu", description="Local-First Computer Use CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_state = sub.add_parser("state")
    p_state.add_argument("--app", default=None)
    p_state.add_argument("--hwnd", default=None)
    p_state.add_argument("--browser", action="store_true")
    p_state.add_argument("--tab-id", type=int, default=None)
    p_state.add_argument("--diff", action="store_true")
    p_state.add_argument("--vision", action="store_true")
    p_state.add_argument("--som", action="store_true")
    p_state.add_argument("--include-shell", action="store_true")
    p_state.add_argument("--scope", choices=["content", "window"], default="content")
    p_state.add_argument("--query", default=None)
    p_state.add_argument("--interactive-only", action="store_true")
    p_state.add_argument("--max-inline", type=int, default=80)
    p_state.set_defaults(func=cmd_state)

    p_crop = sub.add_parser("crop")
    p_crop.add_argument("ref", nargs="?", default=None)
    p_crop.add_argument("--rect", default=None)
    p_crop.add_argument("--pad", type=int, default=24)
    p_crop.add_argument("--max-dim", type=int, default=1024)
    p_crop.add_argument("--out", default=None)
    p_crop.add_argument("--hwnd", default=None)
    p_crop.add_argument("--app", default=None)
    p_crop.set_defaults(func=cmd_crop)

    p_act = sub.add_parser("act")
    p_act.add_argument("ref")
    p_act.add_argument("action", choices=["invoke", "click", "right_click", "double_click", "hover", "set_value", "toggle", "select", "expand", "scroll_item", "press_key", "hotkey", "type_text"])
    p_act.add_argument("--val", default=None)
    p_act.add_argument("--approved", action="store_true")
    p_act.add_argument("--require-foreground", action="store_true")
    p_act.set_defaults(func=cmd_act)

    p_mouse = sub.add_parser("mouse")
    p_mouse.add_argument("mouse_action", choices=["move", "hover", "click", "left_click", "right_click", "double_click", "middle_click", "drag", "scroll"])
    p_mouse.add_argument("--x", type=int, default=0)
    p_mouse.add_argument("--y", type=int, default=0)
    p_mouse.add_argument("--end-x", type=int, default=0)
    p_mouse.add_argument("--end-y", type=int, default=0)
    p_mouse.add_argument("--delta", type=int, default=-3)
    p_mouse.add_argument("--horizontal", action="store_true")
    p_mouse.add_argument("--steps", type=int, default=10)
    p_mouse.add_argument("--hwnd", default=None)
    p_mouse.add_argument("--require-foreground", action="store_true")
    p_mouse.add_argument("--approved", action="store_true")
    p_mouse.set_defaults(func=cmd_mouse)

    p_launch = sub.add_parser("launch")
    p_launch.add_argument("target")
    p_launch.add_argument("--args", default=None)
    p_launch.add_argument("--working-dir", default=None)
    p_launch.add_argument("--approved", action="store_true")
    p_launch.set_defaults(func=cmd_launch)

    p_key = sub.add_parser("key")
    p_key.add_argument("keys")
    p_key.add_argument("--mode", choices=["hotkey", "press_key", "type_text"], default="hotkey")
    p_key.add_argument("--hwnd", default=None)
    p_key.add_argument("--app", default=None)
    p_key.add_argument("--browser", action="store_true")
    p_key.add_argument("--tab-id", type=int, default=None)
    p_key.add_argument("--repeat", type=int, default=1)
    p_key.add_argument("--interval-ms", type=int, default=15)
    p_key.add_argument("--require-foreground", action="store_true")
    p_key.add_argument("--no-activate", action="store_true")
    p_key.add_argument("--global", dest="global_hotkey", action="store_true")
    p_key.add_argument("--approved", action="store_true")
    p_key.set_defaults(func=cmd_key)

    p_batch = sub.add_parser("batch")
    p_batch.add_argument("file")
    p_batch.add_argument("--approved", action="store_true")
    p_batch.set_defaults(func=cmd_batch)

    p_t0 = sub.add_parser("tier0")
    p_t0.add_argument("tier0_cmd", choices=["fs-list", "fs-read", "csv-summary", "com-probe"])
    p_t0.add_argument("rest", nargs="*")
    p_t0.set_defaults(func=cmd_tier0)

    p_kill = sub.add_parser("kill")
    p_kill.set_defaults(func=cmd_kill)

    p_resume = sub.add_parser("resume")
    p_resume.add_argument("--reset-kill", action="store_true")
    p_resume.set_defaults(func=cmd_resume)

    p_status = sub.add_parser("status")
    p_status.set_defaults(func=cmd_status)

    p_metrics = sub.add_parser("metrics")
    p_metrics.add_argument("--limit", type=int, default=100)
    p_metrics.add_argument("--since-hours", type=float, default=None)
    p_metrics.add_argument("--dashboard", action="store_true")
    p_metrics.add_argument("--out", default=None)
    p_metrics.add_argument("--open", action="store_true")
    p_metrics.set_defaults(func=cmd_metrics)

    p_audit = sub.add_parser("audit")
    p_audit.add_argument("--limit", type=int, default=20)
    p_audit.add_argument("--verify", action="store_true")
    p_audit.set_defaults(func=cmd_audit)

    p_skill = sub.add_parser("skill")
    skill_sub = p_skill.add_subparsers(dest="skill_cmd", required=True)

    p_sk_list = skill_sub.add_parser("list")
    p_sk_list.set_defaults(func=cmd_skill)

    p_sk_show = skill_sub.add_parser("show")
    p_sk_show.add_argument("skill_id")
    p_sk_show.set_defaults(func=cmd_skill)

    p_sk_ts = skill_sub.add_parser("trace-start")
    p_sk_ts.add_argument("--name", default="")
    p_sk_ts.set_defaults(func=cmd_skill)

    p_sk_te = skill_sub.add_parser("trace-end")
    p_sk_te.set_defaults(func=cmd_skill)

    p_sk_mine = skill_sub.add_parser("mine")
    p_sk_mine.add_argument("--min-runs", type=int, default=2)
    p_sk_mine.set_defaults(func=cmd_skill)

    p_sk_comp = skill_sub.add_parser("compile")
    p_sk_comp.add_argument("--name", default=None)
    p_sk_comp.add_argument("--trace-ids", default=None)
    p_sk_comp.add_argument("--desc", default="")
    p_sk_comp.set_defaults(func=cmd_skill)

    p_sk_run = skill_sub.add_parser("run")
    p_sk_run.add_argument("skill_id")
    p_sk_run.add_argument("--args", default=None)
    p_sk_run.add_argument("--hwnd", default=None)
    p_sk_run.add_argument("--app", default=None)
    p_sk_run.add_argument("--approved", action="store_true")
    p_sk_run.add_argument("--require-foreground", action="store_true")
    p_sk_run.set_defaults(func=cmd_skill)

    p_sk_del = skill_sub.add_parser("delete")
    p_sk_del.add_argument("skill_id")
    p_sk_del.set_defaults(func=cmd_skill)

    p_pip = sub.add_parser("pip")
    pip_sub = p_pip.add_subparsers(dest="pip_cmd", required=True)

    p_pip_start = pip_sub.add_parser("start")
    p_pip_start.add_argument("--mode", choices=["job_window_fence", "secondary_desktop"], default="job_window_fence")
    p_pip_start.set_defaults(func=cmd_pip)

    p_pip_status = pip_sub.add_parser("status")
    p_pip_status.set_defaults(func=cmd_pip)

    p_pip_attach = pip_sub.add_parser("attach")
    p_pip_attach.add_argument("--hwnd", default=None)
    p_pip_attach.add_argument("--app", default=None)
    p_pip_attach.set_defaults(func=cmd_pip)

    p_pip_detach = pip_sub.add_parser("detach")
    p_pip_detach.add_argument("--hwnd", required=True)
    p_pip_detach.set_defaults(func=cmd_pip)

    p_pip_launch = pip_sub.add_parser("launch")
    p_pip_launch.add_argument("--exe", required=True)
    p_pip_launch.add_argument("--args", default=None)
    p_pip_launch.set_defaults(func=cmd_pip)

    p_pip_stop = pip_sub.add_parser("stop")
    p_pip_stop.add_argument("--kill-apps", action="store_true")
    p_pip_stop.set_defaults(func=cmd_pip)

    args = parser.parse_args()
    try:
        return args.func(args)
    finally:
        close_ocr_worker()


if __name__ == "__main__":
    sys.exit(main())
