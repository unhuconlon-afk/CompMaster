"""
Automated Phase 2.5 Security & Protocol Hardening Test Suite (Python 3.12 stdlib only).

Verifies fixes for Critical (#1-#4), High (#5-#9), and Medium/Low (#10-#15, #18) findings
from security_threat_review.md while keeping all Phase 0-2 invariants intact.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple

TESTS_DIR = Path(__file__).resolve().parent
ROOT_DIR = TESTS_DIR.parent
CLI_DIR = ROOT_DIR / "cli"
HOOKS_DIR = ROOT_DIR / "hooks"
EXT_DIR = ROOT_DIR / "browser-extension"
ENGINE_EXE = ROOT_DIR / "engine" / "CuEngine" / "bin" / "Release" / "net9.0-windows" / "CuEngine.exe"

if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))
if str(HOOKS_DIR) not in sys.path:
    sys.path.insert(0, str(HOOKS_DIR))

from daemon.tier1_browser.native_host import poll_once, translate_envelope_for_extension  # noqa: E402
from policy import classify_action  # noqa: E402
from pre_tool_guard import evaluate_pre_tool_use  # noqa: E402
import tier0  # noqa: E402
import test_phase0_phase1 as _p01  # noqa: E402

_DACL_SECURITY_INFORMATION = 0x00000004
_ERROR_MORE_DATA = 234
_ERROR_BROKEN_PIPE = 109


def _pipe_exchange_full(pipe_path: str, envelope: Dict[str, Any]) -> Dict[str, Any]:
    h = _p01.TestArea6WormAndNamedPipeIpc._open_pipe_with_retry(
        pipe_path, _p01._GENERIC_READ | _p01._GENERIC_WRITE
    )
    try:
        msg = (json.dumps(envelope) + "\n").encode("utf-8")
        written = wintypes.DWORD(0)
        ok_w = _p01._kernel32.WriteFile(h, msg, len(msg), ctypes.byref(written), None)
        if not ok_w:
            raise OSError(f"WriteFile failed: {ctypes.get_last_error()}")

        chunks: List[bytes] = []
        buf = ctypes.create_string_buffer(65536)
        read_n = wintypes.DWORD(0)
        while True:
            ok_r = _p01._kernel32.ReadFile(h, buf, len(buf), ctypes.byref(read_n), None)
            if read_n.value > 0:
                chunks.append(buf.raw[: read_n.value])
            if ok_r:
                if read_n.value == 0 or (chunks and b"\n" in chunks[-1]):
                    break
            else:
                err = ctypes.get_last_error()
                if err == _ERROR_MORE_DATA:
                    continue
                if err == _ERROR_BROKEN_PIPE:
                    break
                raise OSError(f"ReadFile failed: {err}")
        return json.loads(b"".join(chunks).decode("utf-8-sig").strip())
    finally:
        _p01._kernel32.CloseHandle(h)


def _build_env5(
    key: bytes,
    command: str,
    payload: Dict[str, Any],
    *,
    req_id: Optional[str] = None,
    nonce: Optional[str] = None,
    ts_ms: Optional[int] = None,
) -> Dict[str, Any]:
    rid = req_id or f"{int(time.time() * 1000)}_{secrets.token_hex(4)}"
    nc = nonce or secrets.token_hex(8)
    ts = int(time.time() * 1000) if ts_ms is None else ts_ms
    pjson = json.dumps(payload, separators=(",", ":"))
    canonical = f"{rid}|{command}|{pjson}|{nc}|{ts}"
    sig = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "id": rid,
        "command": command,
        "payloadJson": pjson,
        "nonce": nc,
        "tsMs": ts,
        "hmac": sig,
    }


def _query_pipe_dacl_and_label_sddl(pipe_path: str) -> str:
    h = _p01.TestArea6WormAndNamedPipeIpc._open_pipe_with_retry(
        pipe_path, _p01._GENERIC_READ | _p01._GENERIC_WRITE | _p01._READ_CONTROL
    )
    p_sd = ctypes.c_void_p()
    sddl_ptr = wintypes.LPWSTR()
    try:
        info_flags = _DACL_SECURITY_INFORMATION | _p01._LABEL_SECURITY_INFORMATION
        rc = _p01._advapi32.GetSecurityInfo(
            h,
            _p01._SE_FILE_OBJECT,
            info_flags,
            None,
            None,
            None,
            None,
            ctypes.byref(p_sd),
        )
        if rc != 0 or not p_sd.value:
            raise OSError(f"GetSecurityInfo failed with rc={rc}")
        ok = _p01._advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            p_sd, _p01._SDDL_REVISION_1, info_flags, ctypes.byref(sddl_ptr), None
        )
        if not ok or not sddl_ptr.value:
            raise OSError(f"ConvertSecurityDescriptorToStringSecurityDescriptorW failed: {ctypes.get_last_error()}")
        return str(sddl_ptr.value)
    finally:
        if sddl_ptr.value:
            _p01._kernel32.LocalFree(sddl_ptr)
        if p_sd.value:
            _p01._kernel32.LocalFree(p_sd)
        _p01._kernel32.CloseHandle(h)


class TestPhase25SecurityHardening(unittest.TestCase):
    def test_vuln1_resume_requires_force_ask_and_state_files_protected(self) -> None:
        for cmd in ("cu resume", "python cli/cu.py resume", "cu.cmd --state-dir .cu_state resume"):
            with self.subTest(cmd=cmd):
                dec = evaluate_pre_tool_use(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": str(ROOT_DIR)}
                )
                self.assertEqual(dec["decision"], "force_ask", dec)
                self.assertIn("HUMAN_CONFIRMATION_REQUIRED", dec.get("reason", ""))

        deny_cmds = [
            "rm .cu_state/KILL_SWITCH",
            "del .cu_state\\PAUSED_FOR_HUMAN",
            "Remove-Item .cu_state\\KILL_SWITCH",
            "type .cu_state\\session.key",
            "cat .cu_state/session.key",
            "echo {} > .cu_state/ipc/requests/x.json",
            "rm .cu_state/daemon_audit.jsonl",
        ]
        for cmd in deny_cmds:
            with self.subTest(cmd=cmd):
                dec = evaluate_pre_tool_use(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": str(ROOT_DIR)}
                )
                self.assertEqual(dec["decision"], "deny", f"Expected deny for {cmd!r}, got {dec}")

    def test_vuln2_vuln3_daemon_enforces_policy_and_unspoofable_statedir(self) -> None:
        helper = _p01.TestArea6WormAndNamedPipeIpc()
        with tempfile.TemporaryDirectory() as td, _p01.SelftestSession() as st:
            state_dir = Path(td)
            proc, info = helper._start_daemon(state_dir)
            try:
                pipe_path = info["pipe"]
                key = bytes.fromhex((state_dir / "session.key").read_text(encoding="utf-8-sig").strip())
                snap = st.snapshot()
                save_btn = _p01.find_el(snap, "SaveDraftBtn")
                send_btn = _p01.find_el(snap, "SendTransferBtn")

                # A. Activate KILL_SWITCH in daemon state_dir and attempt StateDir spoofing directly over Named Pipe
                (state_dir / "KILL_SWITCH").write_text("1", encoding="utf-8")
                spoof_req = _p01.build_act_req(snap, save_btn, "invoke")
                spoof_req["stateDir"] = r"C:\Temp\fake_unprotected_state"
                resp_kill = _pipe_exchange_full(pipe_path, _build_env5(key, "act", spoof_req))
                self.assertFalse(resp_kill["ok"])
                self.assertEqual(json.loads(resp_kill["resultJson"])["status"], "KILLED_BY_USER")
                (state_dir / "KILL_SWITCH").unlink()

                # B. Direct L2 action over Named Pipe bypassing CLI without approved=True must halt inside daemon
                l2_unapproved = _p01.build_act_req(snap, send_btn, "invoke")
                l2_unapproved["approved"] = False
                resp_l2 = _pipe_exchange_full(pipe_path, _build_env5(key, "act", l2_unapproved))
                self.assertFalse(resp_l2["ok"])
                self.assertEqual(json.loads(resp_l2["resultJson"])["status"], "HALTED_L2_CONFIRM_REQUIRED")

                # Verify transfer was NOT executed
                post_check = st.snapshot()
                self.assertNotIn("Transfer Sent", _p01.find_el(post_check, "StatusBanner")["name"])

                # C. With approved=True, daemon executes L2 action
                l2_approved = _p01.build_act_req(post_check, _p01.find_el(post_check, "SendTransferBtn"), "invoke")
                l2_approved["approved"] = True
                resp_ok = _pipe_exchange_full(pipe_path, _build_env5(key, "act", l2_approved))
                self.assertTrue(resp_ok["ok"], resp_ok)
                self.assertEqual(json.loads(resp_ok["resultJson"])["status"], "CHANGED")

                # D. Verify daemon-side hash-chained daemon_audit.jsonl
                audit_path = state_dir / "daemon_audit.jsonl"
                self.assertTrue(audit_path.exists())
                entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
                self.assertGreaterEqual(len(entries), 3)
                statuses = [e["status"] for e in entries]
                self.assertIn("KILLED_BY_USER", statuses)
                self.assertIn("HALTED_L2_CONFIRM_REQUIRED", statuses)
                self.assertIn("CHANGED", statuses)

                expected_prev = "0" * 64
                for entry in entries:
                    self.assertEqual(entry["prevHash"], expected_prev)
                    canonical = f"{entry['prevHash']}|{entry['tsMs']}|{entry['command']}|{entry['status']}|{entry['detail']}"
                    recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                    self.assertEqual(entry["hash"], recomputed)
                    expected_prev = entry["hash"]
            finally:
                helper._stop_daemon(proc)

    def test_vuln4_vuln7_vuln13_vuln15_extension_and_native_host_hardening(self) -> None:
        manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
        self.assertIn("storage", set(manifest.get("permissions", [])))

        bg = (EXT_DIR / "background.js").read_text(encoding="utf-8")
        self.assertNotIn("Runtime.enable", bg)
        for token in (
            "Agent Workspace",
            "DENIED_OUTSIDE_TAB_GROUP",
            "Target.setAutoAttach",
            "cu_keepalive",
            "TOCTOU_ORIGIN_CHANGED",
            "DENIED_USER_GESTURE_REQUIRED",
            "DENIED_L3_ORIGIN",
            "MISSING_EXPECTED_ORIGIN",
            "MISSING_BACKEND_NODE_ID",
            "CLICKJACK_OVERLAY_DETECTED",
            "TOCTOU_ELEMENT_DRIFTED",
            "DOM.scrollIntoViewIfNeeded",
            "DOM.getNodeForLocation",
            "Accessibility.getPartialAXTree",
            "blessedGroupIds",
        ):
            self.assertIn(token, bg, f"Missing expected security token {token!r} in background.js")

        # Schema translation matches background.js onNativeMessage({id, action, tabId, expectedOrigin, params})
        sample_env = _build_env5(
            b"0" * 32,
            "browser_act",
            {"tabId": 9, "backendDOMNodeId": 202, "expectedOrigin": "https://app.test", "action": "invoke"},
        )
        translated = translate_envelope_for_extension(sample_env)
        self.assertEqual(translated["id"], sample_env["id"])
        self.assertEqual(translated["action"], "browser_act")
        self.assertEqual(translated["tabId"], 9)
        self.assertEqual(translated["expectedOrigin"], "https://app.test")
        self.assertEqual(translated["params"]["backendDOMNodeId"], 202)

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            key = secrets.token_bytes(32)
            (state_dir / "session.key").write_text(key.hex(), encoding="utf-8")
            req_dir = state_dir / "browser_ipc" / "requests"
            resp_dir = state_dir / "browser_ipc" / "responses"
            req_dir.mkdir(parents=True)

            forwarded: List[str] = []

            def fake_ext(env: Dict[str, Any]) -> Dict[str, Any]:
                forwarded.append(env["id"])
                return {"ok": True, "resultJson": json.dumps({"ok": True, "status": "CHANGED"})}

            def send_one(cmd: str, payload: Dict[str, Any], tag: str) -> Dict[str, Any]:
                env = _build_env5(key, cmd, payload, req_id=tag)
                (req_dir / f"{tag}.json").write_text(json.dumps(env), encoding="utf-8")
                poll_once(state_dir, send_to_ext_fn=fake_ext)
                return json.loads((resp_dir / f"{tag}.json").read_text(encoding="utf-8"))

            r_group = send_one("add_active_tab_to_group", {}, "t_group")
            self.assertFalse(r_group["ok"])
            self.assertEqual(r_group["error"], "DENIED_USER_GESTURE_REQUIRED")

            r_no_orig = send_one(
                "browser_act",
                {"tabId": 5, "backendDOMNodeId": 1, "action": "invoke", "expectedName": "Save Draft"},
                "t_noorig",
            )
            self.assertEqual(json.loads(r_no_orig["resultJson"])["status"], "MISSING_EXPECTED_ORIGIN")

            r_l3 = send_one(
                "browser_act",
                {"tabId": 5, "backendDOMNodeId": 2, "expectedOrigin": "chrome://password-manager", "action": "invoke"},
                "t_l3",
            )
            self.assertEqual(json.loads(r_l3["resultJson"])["status"], "DENIED_L3")

            r_l2 = send_one(
                "browser_act",
                {
                    "tabId": 5,
                    "backendDOMNodeId": 3,
                    "expectedOrigin": "https://app.test",
                    "expectedName": "Thanh toán",
                    "action": "invoke",
                    "approved": False,
                },
                "t_l2",
            )
            self.assertEqual(json.loads(r_l2["resultJson"])["status"], "HALTED_L2_CONFIRM_REQUIRED")
            self.assertEqual(forwarded, [], "Blocked browser commands must never be forwarded to Chrome extension")

            r_ok = send_one(
                "browser_act",
                {
                    "tabId": 5,
                    "backendDOMNodeId": 4,
                    "expectedOrigin": "https://app.test",
                    "expectedName": "Save Draft",
                    "action": "invoke",
                },
                "t_ok",
            )
            self.assertTrue(r_ok["ok"])
            self.assertEqual(forwarded, ["t_ok"])

    def test_vuln5_vuln6_hook_blocks_bypasses_and_fails_closed(self) -> None:
        bypass_cmds = [
            f"{ENGINE_EXE} act --request-json req.json",
            'python -c "import cu; cu._execute_single_action(None, None, \'e1\', \'invoke\', None, True, False)"',
            "copy cli\\cu.py bypass.py",
            f"Copy-Item {ENGINE_EXE} C:\\Temp\\x.exe",
        ]
        for cmd in bypass_cmds:
            with self.subTest(cmd=cmd):
                dec = evaluate_pre_tool_use(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": str(ROOT_DIR)}
                )
                self.assertEqual(dec["decision"], "deny", f"Expected deny for bypass {cmd!r}, got {dec}")

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            snap_dir = sd / "snapshots"
            snap_dir.mkdir(parents=True)
            (snap_dir / "latest.json").write_text("{corrupt json", encoding="utf-8")
            dec_corrupt = evaluate_pre_tool_use(
                {
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu --state-dir "{sd}" act e1 invoke'}},
                    "cwd": str(ROOT_DIR),
                }
            )
            self.assertEqual(dec_corrupt["decision"], "deny")
            self.assertIn("HOOK_FAIL_CLOSED", dec_corrupt.get("reason", ""))

            (snap_dir / "latest.json").write_text(json.dumps({"window": {}, "elements": []}), encoding="utf-8")
            bad_batch = sd / "bad_batch.json"
            bad_batch.write_text("[123]", encoding="utf-8")
            dec_batch = evaluate_pre_tool_use(
                {
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu --state-dir "{sd}" batch "{bad_batch}"'}},
                    "cwd": str(ROOT_DIR),
                }
            )
            self.assertEqual(dec_batch["decision"], "deny")
            self.assertIn("HOOK_INVALID_BATCH", dec_batch.get("reason", ""))

        # Subprocess malformed stdin must fail-closed rather than crash
        proc = subprocess.run(
            [sys.executable, str(HOOKS_DIR / "pre_tool_guard.py")],
            cwd=str(ROOT_DIR),
            input="{not valid json",
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["decision"], "deny")
        self.assertIn("HOOK_FAIL_CLOSED", out["reason"])

    def test_vuln8_tier0_workspace_confinement_and_state_dir_block(self) -> None:
        r_win = tier0.fs_read(r"C:\Windows\win.ini")
        self.assertFalse(r_win["ok"])
        self.assertEqual(r_win["status"], "L3_DENIED")
        self.assertIn("PATH_OUTSIDE_WORKSPACE", r_win.get("error", ""))

        trav = os.path.join(str(ROOT_DIR), "..", "..", "Windows", "win.ini")
        r_trav = tier0.fs_read(trav)
        self.assertFalse(r_trav["ok"])
        self.assertEqual(r_trav["status"], "L3_DENIED")

        with tempfile.TemporaryDirectory() as td:
            cu_state = Path(td) / ".cu_state"
            cu_state.mkdir()
            skey = cu_state / "session.key"
            skey.write_text("deadbeef", encoding="utf-8")
            (cu_state / "notes.txt").write_text("internal", encoding="utf-8")
            self.assertEqual(tier0.fs_read(str(skey))["status"], "L3_DENIED")
            self.assertEqual(tier0.fs_read(str(cu_state / "notes.txt"))["status"], "L3_DENIED")
            self.assertEqual(tier0.fs_list(str(cu_state))["status"], "L3_DENIED")

    def test_vuln10_vuln11_replay_stale_timestamp_and_pipe_squatting_dacl(self) -> None:
        helper = _p01.TestArea6WormAndNamedPipeIpc()
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            proc, info = helper._start_daemon(state_dir)
            try:
                pipe_path = info["pipe"]
                key = bytes.fromhex((state_dir / "session.key").read_text(encoding="utf-8-sig").strip())

                # 1. Verify Pipe DACL excludes broad Authenticated Users (AU) while preserving Low-IL SACL
                sddl = _query_pipe_dacl_and_label_sddl(pipe_path)
                self.assertIn("(ML;;NW;;;LW)", sddl)
                self.assertNotIn(";;;AU)", sddl, f"DACL must not grant AU access: {sddl!r}")

                # 2. Second daemon on same pipe is rejected by FILE_FLAG_FIRST_PIPE_INSTANCE
                with tempfile.TemporaryDirectory() as td2:
                    p2 = subprocess.run(
                        [str(ENGINE_EXE), "daemon", "--state-dir", td2],
                        cwd=str(ROOT_DIR),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        timeout=10,
                    )
                    self.assertEqual(p2.returncode, 4, p2.stdout + p2.stderr)
                    self.assertIn("PIPE_SQUATTING_DETECTED", p2.stderr)

                # 3. Replay attack on Named Pipe
                env_ok = _build_env5(key, "ping", {}, req_id="r_pipe_1", nonce="fixed_nonce_1")
                r1 = _pipe_exchange_full(pipe_path, env_ok)
                self.assertTrue(r1["ok"], r1)
                r_replay = _pipe_exchange_full(pipe_path, env_ok)
                self.assertFalse(r_replay["ok"])
                self.assertEqual(r_replay["error"], "REPLAY_DETECTED")

                # 4. Stale timestamp (> 30s skew) on Named Pipe
                stale_ts = int(time.time() * 1000) - 120_000
                env_stale = _build_env5(key, "ping", {}, req_id="r_stale_1", ts_ms=stale_ts)
                r_stale = _pipe_exchange_full(pipe_path, env_stale)
                self.assertFalse(r_stale["ok"])
                self.assertEqual(r_stale["error"], "STALE_TIMESTAMP")
            finally:
                helper._stop_daemon(proc)

        # 5. Replay & Stale Timestamp on native_host.poll_once
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            key = secrets.token_bytes(32)
            (sd / "session.key").write_text(key.hex(), encoding="utf-8")
            req_dir = sd / "browser_ipc" / "requests"
            resp_dir = sd / "browser_ipc" / "responses"
            req_dir.mkdir(parents=True)

            env1 = _build_env5(key, "ping", {}, req_id="b_1", nonce="b_nonce_1")
            (req_dir / "b_1.json").write_text(json.dumps(env1), encoding="utf-8")
            poll_once(sd)
            self.assertTrue(json.loads((resp_dir / "b_1.json").read_text(encoding="utf-8"))["ok"])

            (req_dir / "b_1.json").write_text(json.dumps(env1), encoding="utf-8")
            poll_once(sd)
            self.assertEqual(json.loads((resp_dir / "b_1.json").read_text(encoding="utf-8"))["error"], "REPLAY_DETECTED")

            stale_env = _build_env5(key, "ping", {}, req_id="b_2", ts_ms=int(time.time() * 1000) - 120_000)
            (req_dir / "b_2.json").write_text(json.dumps(stale_env), encoding="utf-8")
            poll_once(sd)
            self.assertEqual(json.loads((resp_dir / "b_2.json").read_text(encoding="utf-8"))["error"], "STALE_TIMESTAMP")

    def test_vuln12_unicode_zero_width_homoglyph_and_contextual_l2(self) -> None:
        win = {"title": "Workspace", "processName": "app.exe"}
        obfuscated_l2 = [
            "Pa\u200by",
            "Thanh\u200b toán",
            "\uff30\uff41\uff59",  # Fullwidth Pay
            "\u0405end",  # Cyrillic Ѕ + end
            "\u0420\u0430y",  # Cyrillic Р + а + y
            "\u0422hanh to\u0430\u0301n",  # Cyrillic Т + а + combining acute
            "\u0422hanh t\u043eán",  # Cyrillic Т + о
        ]
        for label in obfuscated_l2:
            with self.subTest(label=label):
                lvl, _ = classify_action(win, {"controlType": "Button", "name": label, "automationId": "b1"}, "invoke")
                self.assertEqual(lvl, "L2", f"Expected L2 for obfuscated label {label!r}, got {lvl}")

        checkout_win = {"title": "Order Checkout", "url": "https://shop.example/checkout", "processName": "chrome.exe"}
        for generic_label in ("OK", "Tiếp tục"):
            lvl, reason = classify_action(
                checkout_win, {"controlType": "Button", "name": generic_label, "automationId": "ok1"}, "invoke"
            )
            self.assertEqual(lvl, "L2", f"Expected contextual L2 for {generic_label!r}, got {lvl}")
            self.assertIn("L2_CONTEXTUAL_COMMIT", reason)

        # Safe benign OK on Notepad stays L1; Vietnamese diacritics preserved
        lvl_notepad, _ = classify_action(
            {"title": "Untitled - Notepad", "processName": "notepad.exe"},
            {"controlType": "Button", "name": "OK", "automationId": "ok1"},
            "invoke",
        )
        self.assertEqual(lvl_notepad, "L1")
        lvl_vi_safe, _ = classify_action(
            win, {"controlType": "Button", "name": "Lưu nháp", "automationId": "draft1"}, "invoke"
        )
        self.assertEqual(lvl_vi_safe, "L1")

    def test_vuln14_batch_ref_mutation_aborts(self) -> None:
        import cu

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            snap_dir = state_dir / "snapshots"
            snap_dir.mkdir(parents=True)
            key = secrets.token_bytes(32)
            (state_dir / "session.key").write_text(key.hex(), encoding="utf-8")
            (state_dir / "browser_ipc" / "requests").mkdir(parents=True)

            init_snap = {
                "window": {
                    "source": "browser",
                    "hwnd": "tab:1",
                    "pid": 0,
                    "processName": "chrome.exe",
                    "title": "Shop",
                    "origin": "https://app.test",
                },
                "elements": [
                    {"refId": "e1", "controlType": "Button", "name": "Preview", "automationId": "PrevBtn", "backendDOMNodeId": 10},
                    {"refId": "e2", "controlType": "Button", "name": "Save Draft", "automationId": "DraftBtn", "backendDOMNodeId": 11},
                ],
            }
            (snap_dir / "latest.json").write_text(json.dumps(init_snap), encoding="utf-8")

            dispatched_names: List[str] = []

            def fake_ext(env: Dict[str, Any]) -> Dict[str, Any]:
                payload = json.loads(env["payloadJson"])
                dispatched_names.append(payload.get("expectedName", ""))
                mutated_post_snap = {
                    "window": init_snap["window"],
                    "elements": [
                        {"refId": "e1", "controlType": "Button", "name": "Preview", "automationId": "PrevBtn", "backendDOMNodeId": 10},
                        {"refId": "e2", "controlType": "Button", "name": "Transfer Funds", "automationId": "SendBtn", "backendDOMNodeId": 99},
                    ],
                }
                return {
                    "ok": True,
                    "resultJson": json.dumps({"ok": True, "status": "CHANGED", "postSnapshot": mutated_post_snap}),
                }

            batch_file = state_dir / "mutating_batch.json"
            batch_file.write_text(
                json.dumps([
                    {"ref": "e1", "action": "invoke"},
                    {"ref": "e2", "action": "invoke"},
                ]),
                encoding="utf-8",
            )

            import threading

            stop = threading.Event()

            def loop() -> None:
                while not stop.is_set():
                    poll_once(state_dir, send_to_ext_fn=fake_ext)
                    time.sleep(0.01)

            t = threading.Thread(target=loop, daemon=True)
            t.start()
            try:
                r = _p01.run_cu_cli(["batch", str(batch_file)], state_dir)
                self.assertNotEqual(r.returncode, 0)
                res = json.loads(r.stdout)
                self.assertFalse(res["ok"])
                self.assertEqual(res["completed_steps"], 2)
                self.assertEqual(res["results"][0]["status"], "CHANGED")
                self.assertEqual(res["results"][1]["status"], "TOCTOU_BATCH_REF_MUTATED")
                self.assertEqual(dispatched_names, ["Preview"], "Step 2 must abort before IPC dispatch when ref mutates")
            finally:
                stop.set()
                t.join(timeout=2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
