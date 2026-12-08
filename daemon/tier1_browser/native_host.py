"""
Chrome Native Messaging binary framing and Workspace Browser IPC Queue bridge (`daemon.tier1_browser.native_host`).
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import queue
import struct
import sys
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

_ROOT_DIR = Path(__file__).resolve().parent.parent.parent
_CLI_DIR = _ROOT_DIR / "cli"
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))
if str(_CLI_DIR) not in sys.path:
    sys.path.insert(0, str(_CLI_DIR))

from daemon.tier1_browser.human_takeover import get_paused_for_human
from policy import classify_action

MAX_MESSAGE_BYTES = 1024 * 1024  # 1 MB
MAX_TS_SKEW_MS = 30_000
_SEEN_NONCE_LIMIT = 512

_NONCE_LOCK = threading.Lock()
_SEEN_NONCES_BY_STATE: Dict[str, Dict[str, int]] = {}


def encode_message(obj: Dict[str, Any]) -> bytes:
    """Encode a dictionary object into Chrome Native Messaging binary framing.

    Format: 4-byte little-endian unsigned integer length + UTF-8 encoded JSON payload.
    Raises ValueError("NATIVE_MSG_TOO_LARGE") if encoded payload exceeds MAX_MESSAGE_BYTES.
    """
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_MESSAGE_BYTES:
        raise ValueError("NATIVE_MSG_TOO_LARGE")
    return struct.pack("<I", len(raw)) + raw


def read_message(stream: Any) -> Optional[Dict[str, Any]]:
    """Read a Chrome Native Messaging framed message from a binary stream.

    Reads 4-byte little-endian length header. Returns None on clean EOF.
    Raises ValueError on truncated payload or oversized payload (> MAX_MESSAGE_BYTES).
    Returns parsed JSON dictionary object.
    """
    header = stream.read(4)
    if not header:
        return None
    if len(header) < 4:
        raise ValueError("NATIVE_MSG_TRUNCATED_HEADER")

    length = struct.unpack("<I", header)[0]
    if length > MAX_MESSAGE_BYTES:
        raise ValueError("NATIVE_MSG_TOO_LARGE")

    raw = stream.read(length)
    if len(raw) < length:
        raise ValueError("NATIVE_MSG_TRUNCATED_PAYLOAD")

    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"NATIVE_MSG_INVALID_JSON: {e}")


def write_message(stream: Any, obj: Dict[str, Any]) -> None:
    """Write an object as a framed native message to a binary stream and flush."""
    framed = encode_message(obj)
    stream.write(framed)
    if hasattr(stream, "flush"):
        stream.flush()


def verify_envelope_detailed(env: Dict[str, Any], key: bytes) -> Tuple[bool, str]:
    """Verify HMAC-SHA256 signature and optional timestamp window of an IPC envelope.

    Supports both:
      - 5-field signed envelope with `tsMs`: f"{id}|{command}|{payloadJson}|{nonce}|{tsMs}" (±30s skew)
      - Legacy 4-field signed envelope: f"{id}|{command}|{payloadJson}|{nonce}"
    Returns (ok, error_code) where error_code is "OK", "STALE_TIMESTAMP", or "HMAC_VERIFICATION_FAILED".
    """
    try:
        req_id = env.get("id")
        command = env.get("command")
        payload_json = env.get("payloadJson")
        nonce = env.get("nonce")
        sig = env.get("hmac")
        ts_ms = env.get("tsMs")
        if not all(isinstance(x, str) and x for x in [req_id, command, nonce, sig]) or not isinstance(payload_json, str):
            return (False, "HMAC_VERIFICATION_FAILED")

        if ts_ms is not None:
            if isinstance(ts_ms, bool) or not isinstance(ts_ms, (int, float)):
                return (False, "HMAC_VERIFICATION_FAILED")
            ts_int = int(ts_ms)
            canonical = f"{req_id}|{command}|{payload_json}|{nonce}|{ts_int}"
            expected_sig = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig.strip().lower(), expected_sig):
                return (False, "HMAC_VERIFICATION_FAILED")
            now_ms = int(time.time() * 1000)
            if abs(now_ms - ts_int) > MAX_TS_SKEW_MS:
                return (False, "STALE_TIMESTAMP")
            return (True, "OK")

        canonical = f"{req_id}|{command}|{payload_json}|{nonce}"
        expected_sig = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig.strip().lower(), expected_sig):
            return (True, "OK")
        return (False, "HMAC_VERIFICATION_FAILED")
    except Exception:
        return (False, "HMAC_VERIFICATION_FAILED")


def verify_envelope(env: Dict[str, Any], key: bytes) -> bool:
    """Boolean wrapper around verify_envelope_detailed for backward compatibility."""
    ok, _ = verify_envelope_detailed(env, key)
    return ok


def _check_and_record_nonce(state_dir: Path, req_id: str, nonce: str) -> bool:
    """Return True if nonce is fresh and record it; False on replay."""
    state_key = str(state_dir.resolve())
    seen_path = state_dir / "browser_ipc" / "seen_nonces.json"
    now_ms = int(time.time() * 1000)
    id_nonce = f"{req_id}:{nonce}"

    with _NONCE_LOCK:
        cache = _SEEN_NONCES_BY_STATE.setdefault(state_key, {})
        if not cache and seen_path.exists():
            try:
                loaded = json.loads(seen_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    cache.update({str(k): int(v) for k, v in loaded.items()})
            except Exception:
                pass

        if nonce in cache or id_nonce in cache:
            return False

        cache[nonce] = now_ms
        cache[id_nonce] = now_ms

        if len(cache) > _SEEN_NONCE_LIMIT:
            oldest = sorted(cache.items(), key=lambda kv: kv[1])[: len(cache) - _SEEN_NONCE_LIMIT]
            for old_k, _ in oldest:
                cache.pop(old_k, None)

        try:
            seen_path.parent.mkdir(parents=True, exist_ok=True)
            seen_path.write_text(json.dumps(cache, separators=(",", ":")), encoding="utf-8")
        except OSError:
            pass
        return True


def _enforce_browser_host_policy(state_dir: Path, command: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Enforce kill-switch, human pause, origin requirement, and L0-L3 classification before forwarding."""
    if command == "add_active_tab_to_group":
        return {"ok": False, "error": "DENIED_USER_GESTURE_REQUIRED"}

    if command not in {"browser_act", "browser_key"}:
        return None

    if (state_dir / "KILL_SWITCH").exists():
        return {"ok": False, "resultJson": json.dumps({"ok": False, "status": "KILLED_BY_USER"})}

    if get_paused_for_human(state_dir) is not None:
        return {"ok": False, "resultJson": json.dumps({"ok": False, "status": "PAUSED_FOR_HUMAN"})}

    expected_origin = str(payload.get("expectedOrigin") or "").strip()
    if not expected_origin:
        return {"ok": False, "resultJson": json.dumps({"ok": False, "status": "MISSING_EXPECTED_ORIGIN"})}

    if command == "browser_key":
        mode = str(payload.get("mode") or payload.get("action") or "hotkey")
        val = (
            payload.get("keys")
            if "keys" in payload
            else (payload.get("keysOrText") if "keysOrText" in payload else (payload.get("value") if "value" in payload else payload.get("text")))
        )
        level, reason = classify_action(
            {"origin": expected_origin, "url": expected_origin, "processName": "chrome.exe"},
            None,
            mode,
            str(val or ""),
            state_dir=state_dir,
        )
    else:
        action_name = str(payload.get("action") or payload.get("subAction") or "")
        val = payload.get("value") if "value" in payload else payload.get("text")
        semantic = str(val or "") if action_name.lower() in {"press_key", "hotkey", "type_text", "key"} else f"{action_name} {val or ''}"
        level, reason = classify_action(
            {"origin": expected_origin, "url": expected_origin, "processName": "chrome.exe"},
            {
                "controlType": payload.get("expectedControlType", ""),
                "name": payload.get("expectedName", ""),
                "automationId": payload.get("automationId", ""),
            },
            action_name,
            semantic,
            state_dir=state_dir,
        )
    if level == "L3":
        return {"ok": False, "resultJson": json.dumps({"ok": False, "status": "DENIED_L3", "detail": reason})}
    if level == "L2" and not bool(payload.get("approved")):
        return {"ok": False, "resultJson": json.dumps({"ok": False, "status": "HALTED_L2_CONFIRM_REQUIRED", "detail": reason})}
    return None


def translate_envelope_for_extension(env: Dict[str, Any]) -> Dict[str, Any]:
    """Translate a signed Python IPC envelope into the Chrome MV3 extension message contract."""
    payload_raw = env.get("payloadJson") or "{}"
    try:
        payload = json.loads(payload_raw) if isinstance(payload_raw, str) else dict(payload_raw)
    except Exception:
        payload = {}
    return {
        "id": env.get("id", ""),
        "action": env.get("command", ""),
        "tabId": payload.get("tabId"),
        "expectedOrigin": payload.get("expectedOrigin", ""),
        "params": payload,
    }


def poll_once(state_dir: Path, send_to_ext_fn: Optional[Callable[[Dict[str, Any]], None]] = None) -> int:
    """Poll Workspace Browser IPC queue once (`browser_ipc/requests/` -> `browser_ipc/responses/`).

    Verifies session.key HMAC envelope, timestamp skew, replay cache, and host policy,
    dispatches command or forwards to browser extension, writes response JSON, and cleans up request file.
    Returns number of requests processed.
    """
    key_file = state_dir / "session.key"
    req_dir = state_dir / "browser_ipc" / "requests"
    resp_dir = state_dir / "browser_ipc" / "responses"

    if not req_dir.exists():
        return 0

    resp_dir.mkdir(parents=True, exist_ok=True)

    if not key_file.exists():
        return 0

    try:
        key = bytes.fromhex(key_file.read_text(encoding="utf-8-sig").strip())
    except (ValueError, OSError):
        return 0

    processed = 0
    for req_file in sorted(req_dir.glob("*.json")):
        lock_file = req_file.with_suffix(".lock")
        claim_fd: Optional[int] = None
        try:
            claim_fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except OSError:
            continue
        finally:
            if claim_fd is not None:
                try:
                    os.close(claim_fd)
                except OSError:
                    pass

        proc_file = req_file.with_name(f"{req_file.name}.{os.getpid()}.{threading.get_ident()}.processing")
        try:
            try:
                req_file.replace(proc_file)
            except OSError:
                continue

            try:
                raw_text = proc_file.read_text(encoding="utf-8")
                env = json.loads(raw_text)
            except Exception:
                continue

            req_id = env.get("id")
            if not req_id:
                continue

            resp_file = resp_dir / f"{req_id}.json"

            env_ok, env_err = verify_envelope_detailed(env, key)
            if not env_ok:
                resp_data = {"ok": False, "error": env_err}
            elif not _check_and_record_nonce(state_dir, str(req_id), str(env.get("nonce") or "")):
                resp_data = {"ok": False, "error": "REPLAY_DETECTED"}
            else:
                command = env.get("command", "")
                payload_json = env.get("payloadJson", "{}")
                try:
                    payload = json.loads(payload_json) if payload_json else {}
                except Exception:
                    payload = {}

                policy_block = _enforce_browser_host_policy(state_dir, command, payload)
                if policy_block is not None:
                    resp_data = policy_block
                elif command == "ping":
                    resp_data = {"ok": True, "resultJson": json.dumps({"status": "pong"})}
                elif send_to_ext_fn is not None:
                    try:
                        ext_resp = send_to_ext_fn(env)
                        resp_data = ext_resp if isinstance(ext_resp, dict) else {"ok": True, "resultJson": json.dumps(ext_resp)}
                    except Exception as e:
                        resp_data = {"ok": False, "error": f"EXTENSION_DISPATCH_ERROR: {e}"}
                else:
                    resp_data = {"ok": False, "error": f"UNKNOWN_BROWSER_COMMAND: {command}"}

            try:
                tmp_resp = resp_dir / f"{req_id}.{os.getpid()}.{threading.get_ident()}.tmp"
                tmp_resp.write_text(json.dumps(resp_data, separators=(",", ":")), encoding="utf-8")
                tmp_resp.replace(resp_file)
                processed += 1
            except OSError:
                pass
        finally:
            try:
                proc_file.unlink(missing_ok=True)
            except OSError:
                pass
            try:
                lock_file.unlink(missing_ok=True)
            except OSError:
                pass

    return processed


def _enable_windows_binary_stdio() -> None:
    if os.name != "nt":
        return
    try:
        import msvcrt  # type: ignore

        for stream in (sys.stdin, sys.stdout):
            try:
                msvcrt.setmode(stream.fileno(), os.O_BINARY)
            except (AttributeError, OSError, io.UnsupportedOperation):
                pass
    except Exception:
        pass


def run_native_stdio_host(
    state_dir: Path,
    stdin_stream: Any = None,
    stdout_stream: Any = None,
    reply_timeout_s: float = 10.0,
) -> int:
    """Run Chrome Native Messaging STDIO host loop bridging to Workspace Browser IPC queue."""
    req_dir = state_dir / "browser_ipc" / "requests"
    resp_dir = state_dir / "browser_ipc" / "responses"
    req_dir.mkdir(parents=True, exist_ok=True)
    resp_dir.mkdir(parents=True, exist_ok=True)

    pid_path = state_dir / "browser_ipc" / "host.pid"
    try:
        pid_path.write_text(str(os.getpid()), encoding="utf-8")
    except OSError:
        pass

    if stdin_stream is None or stdout_stream is None:
        _enable_windows_binary_stdio()

    stdin_bin = stdin_stream if stdin_stream is not None else sys.stdin.buffer
    stdout_bin = stdout_stream if stdout_stream is not None else sys.stdout.buffer

    reply_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue()
    eof_event = threading.Event()
    write_lock = threading.Lock()

    def _stdin_reader() -> None:
        try:
            while not eof_event.is_set():
                msg = read_message(stdin_bin)
                if msg is None:
                    break
                if msg.get("type") == "ping":
                    continue
                reply_queue.put(msg)
        except (EOFError, OSError, ValueError):
            pass
        finally:
            eof_event.set()

    reader_thread = threading.Thread(target=_stdin_reader, name="cu-native-stdin-reader", daemon=True)
    reader_thread.start()

    def send_via_stdio(env: Dict[str, Any]) -> Dict[str, Any]:
        if eof_event.is_set():
            raise EOFError("Chrome closed Native Messaging pipe")
        ext_msg = translate_envelope_for_extension(env)
        with write_lock:
            write_message(stdout_bin, ext_msg)

        deadline = time.monotonic() + max(0.2, float(reply_timeout_s))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"ok": False, "error": "EXTENSION_REPLY_TIMEOUT"}
            try:
                reply = reply_queue.get(timeout=min(0.05, remaining))
                ok = bool(reply.get("ok"))
                return {
                    "ok": ok,
                    "resultJson": json.dumps(reply, separators=(",", ":")),
                    "error": None if ok else reply.get("status", "EXTENSION_ERROR"),
                }
            except queue.Empty:
                if eof_event.is_set():
                    raise EOFError("Chrome closed Native Messaging pipe")

    try:
        while not eof_event.is_set():
            poll_once(state_dir, send_to_ext_fn=send_via_stdio)
            eof_event.wait(0.025)
    except (EOFError, KeyboardInterrupt):
        return 0
    return 0


if __name__ == "__main__":
    sd = Path(os.environ.get("CU_STATE_DIR") or (_ROOT_DIR / ".cu_state"))
    sys.exit(run_native_stdio_host(sd))
