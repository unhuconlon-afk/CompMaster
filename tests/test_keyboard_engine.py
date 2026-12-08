"""Keyboard Engine Integration Tests (Milestones K1-K5)."""

import ctypes
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from audit_worm import WormAuditLog
import cu
from daemon.skill_compiler import (
    TraceRecorder,
    attempt_heal,
    compile_skill_from_traces,
    run_compiled_skill,
)
from daemon.tier1_browser.human_takeover import set_paused_for_human
from daemon.tier1_browser.native_host import poll_once as browser_poll_once
from hooks.pre_tool_guard import evaluate_pre_tool_use
from policy import classify_action, normalize_key_combo


ENGINE_EXE = ROOT_DIR / "engine" / "CuEngine" / "bin" / "Release" / "net9.0-windows" / "CuEngine.exe"


def _make_signed_browser_env(key: bytes, command: str, payload: dict) -> dict:
    req_id = f"k_{int(time.time() * 1000)}_{secrets.token_hex(4)}"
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


def _start_wpf_and_daemon(state_dir: Path):
    """Spawn WpfTestBench (selftest-e2e) and CuEngine daemon with clean teardown helper."""
    state_dir.mkdir(parents=True, exist_ok=True)
    app_proc = subprocess.Popen(
        [str(ENGINE_EXE), "selftest-e2e"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
    )
    ready_line = app_proc.stdout.readline() if app_proc.stdout else ""
    ready = json.loads(ready_line)
    if not ready.get("ready"):
        app_proc.kill()
        app_proc.wait(timeout=5)
        raise RuntimeError(f"WpfTestBench failed to start: {ready_line}")

    daemon_proc = subprocess.Popen(
        [str(ENGINE_EXE), "daemon", "--state-dir", str(state_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
    )
    daemon_line = daemon_proc.stdout.readline() if daemon_proc.stdout else ""
    daemon_info = json.loads(daemon_line)
    if daemon_info.get("status") != "DAEMON_READY":
        daemon_proc.kill()
        daemon_proc.wait(timeout=5)
        app_proc.kill()
        app_proc.wait(timeout=5)
        raise RuntimeError(f"CuEngine daemon failed to start: {daemon_line}")

    return app_proc, ready, daemon_proc, daemon_info


def _stop_wpf_and_daemon(app_proc, daemon_proc) -> None:
    if app_proc is not None:
        try:
            if app_proc.stdin:
                app_proc.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
                app_proc.stdin.flush()
            app_proc.wait(timeout=3)
        except Exception:
            try:
                app_proc.kill()
                app_proc.wait(timeout=3)
            except Exception:
                pass
        finally:
            for stream in (app_proc.stdin, app_proc.stdout, app_proc.stderr):
                if stream:
                    try:
                        stream.close()
                    except Exception:
                        pass

    if daemon_proc is not None:
        try:
            daemon_proc.terminate()
            daemon_proc.wait(timeout=4)
        except Exception:
            try:
                daemon_proc.kill()
                daemon_proc.wait(timeout=3)
            except Exception:
                pass
        finally:
            for stream in (daemon_proc.stdin, daemon_proc.stdout, daemon_proc.stderr):
                if stream:
                    try:
                        stream.close()
                    except Exception:
                        pass


class TestKeyboardEngine(unittest.TestCase):
    def test_canonical_parser_and_l0_to_l3_policy_parity(self) -> None:
        self.assertEqual(normalize_key_combo("control+shift+s")[0], "Ctrl+Shift+S")
        self.assertEqual(normalize_key_combo("return")[0], "Enter")
        self.assertEqual(normalize_key_combo("escape")[0], "Esc")
        self.assertEqual(normalize_key_combo("cmd+alt+k")[0], "Alt+Win+K")
        self.assertEqual(normalize_key_combo("Win+Alt+K")[0], "Alt+Win+K")
        self.assertEqual(normalize_key_combo("ctrl++")[0], "Ctrl+Plus")
        self.assertEqual(normalize_key_combo("+")[0], "Plus")
        self.assertEqual(normalize_key_combo(" ")[0], "Space")

        for bad in ("", "Ctrl", "Ctrl+Shift", "Ctrl+", "+S", "Ctrl+A+B", "NotAValidKey99"):
            with self.assertRaises(ValueError, msg=f"Expected failure for '{bad}'"):
                normalize_key_combo(bad)

        normal_win = {"processName": "notepad.exe", "title": "notes.txt - Notepad"}

        for k in ("Tab", "Shift+Tab", "Up", "Ctrl+F", "Alt+Left", "Esc", "F5"):
            lvl, _ = classify_action(normal_win, None, "hotkey", k)
            self.assertEqual(lvl, "L0", f"{k} should be L0")

        for k in ("Ctrl+S", "Ctrl+A", "Enter", "Space", "F2", "Backspace"):
            lvl, _ = classify_action(normal_win, None, "hotkey", k)
            self.assertEqual(lvl, "L1", f"{k} should be L1")

        lvl_txt, _ = classify_action(normal_win, None, "type_text", "Xin chào Việt Nam 🚀")
        self.assertEqual(lvl_txt, "L1")

        for k in ("Alt+F4", "Delete", "Shift+Delete", "Ctrl+Enter", "Win+R", "Ctrl+Shift+Delete", "Ctrl+W"):
            lvl, _ = classify_action(normal_win, None, "hotkey", k)
            self.assertEqual(lvl, "L2", f"{k} should be L2")

        checkout_win = {"processName": "chrome.exe", "title": "Checkout Payment Confirmation"}
        self.assertEqual(classify_action(checkout_win, None, "press_key", "Enter")[0], "L2")
        self.assertEqual(
            classify_action(normal_win, {"controlType": "Button", "name": "Send Transfer", "automationId": "SendBtn"}, "press_key", "Space")[0],
            "L2",
        )

        for k in ("Win+Alt+K", "Alt+Win+K", "cmd+alt+k", "Ctrl+Alt+Delete", "Ctrl+Alt+End"):
            lvl, _ = classify_action(normal_win, None, "hotkey", k)
            self.assertEqual(lvl, "L3", f"{k} should be L3")

        self.assertEqual(classify_action(normal_win, None, "type_text", "api_key=sk-live1234567890abcdefghij")[0], "L3")
        self.assertEqual(classify_action({"processName": "1Password.exe", "title": "1Password"}, None, "hotkey", "Tab")[0], "L3")

        hw_report = cu._run_engine(["selftest-keyboard"])
        self.assertTrue(hw_report.get("ok"), hw_report)
        self.assertEqual(hw_report.get("inputStructSize"), 40)
        self.assertEqual(hw_report.get("ctrlSInputs"), 4)
        self.assertTrue(hw_report.get("deleteHasExtendedFlag"))
        self.assertTrue(hw_report.get("altLeftHasExtendedFlag"))
        self.assertTrue(hw_report.get("unicodeSurrogateOrderOk"))
        self.assertEqual(hw_report.get("policyWinAltKLevel"), "L3")
        self.assertGreaterEqual(hw_report.get("keyMapCount", 0), 80)

    def test_pre_tool_guard_keyboard_policies_and_bypass_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / ".cu_state"
            (state_dir / "snapshots").mkdir(parents=True)
            (state_dir / "snapshots" / "latest.json").write_text(
                json.dumps({
                    "window": {"hwnd": "0x1234", "pid": 42, "processName": "notepad.exe", "title": "Untitled"},
                    "elements": [
                        {"refId": "e1", "controlType": "Edit", "name": "Editor", "automationId": "EditorBox"},
                        {"refId": "e2", "controlType": "Button", "name": "Save", "automationId": "SaveBtn"},
                    ],
                }),
                encoding="utf-8",
            )
            batch_allow = Path(td) / "b_allow.json"
            batch_allow.write_text(json.dumps([{"key": "Ctrl+S", "mode": "hotkey"}]), encoding="utf-8")
            batch_l2 = Path(td) / "b_l2.json"
            batch_l2.write_text(json.dumps([{"key": "Ctrl+Enter", "mode": "hotkey"}]), encoding="utf-8")
            batch_l3 = Path(td) / "b_l3.json"
            batch_l3.write_text(json.dumps([{"key": "Win+Alt+K", "mode": "hotkey"}]), encoding="utf-8")

            cases = [
                (f'cu key "Ctrl+F" --state-dir "{state_dir}"', "allow"),
                (f'cu key "Ctrl+S" --state-dir "{state_dir}"', "allow"),
                (f'cu key "Delete" --state-dir "{state_dir}"', "force_ask"),
                (f'cu key "Alt+F4" --state-dir "{state_dir}"', "force_ask"),
                (f'cu key "Ctrl+Enter" --state-dir "{state_dir}"', "force_ask"),
                (f'cu key "Win+R" --state-dir "{state_dir}"', "force_ask"),
                (f'cu key "Win+Alt+K" --state-dir "{state_dir}"', "deny"),
                (f'cu key "Ctrl+Alt+Delete" --state-dir "{state_dir}"', "deny"),
                (f'cu key "sk-live1234567890abcdefghij" --mode type_text --state-dir "{state_dir}"', "deny"),
                (f'cu key "Tab" --app 1Password --state-dir "{state_dir}"', "deny"),
                (f'cu act e1 type_text --val "Xin chào" --state-dir "{state_dir}"', "allow"),
                (f'cu act e1 type_text --val "sk-live1234567890abcdefghij" --state-dir "{state_dir}"', "deny"),
                (f'cu act e2 hotkey --val "Alt+F4" --state-dir "{state_dir}"', "force_ask"),
                (f'cu batch "{batch_allow}" --state-dir "{state_dir}"', "allow"),
                (f'cu batch "{batch_l2}" --state-dir "{state_dir}"', "force_ask"),
                (f'cu batch "{batch_l3}" --state-dir "{state_dir}"', "deny"),
                ('engine/CuEngine/bin/Release/net9.0-windows/CuEngine.exe key-act --request-json "{}"', "deny"),
            ]
            for cmd_line, expected_decision in cases:
                res = evaluate_pre_tool_use({
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd_line}},
                    "cwd": td,
                })
                self.assertEqual(res.get("decision"), expected_decision, f"Failed for {cmd_line}: {res}")

    def test_live_desktop_scancode_unicode_and_latency_e2e(self) -> None:
        self.assertTrue(ENGINE_EXE.exists(), "CuEngine.exe must be built before running live tests.")
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            app_proc = None
            daemon_proc = None
            try:
                app_proc, ready, daemon_proc, _ = _start_wpf_and_daemon(state_dir)
                hwnd = ready["hwnd"]
                pid = int(ready["pid"])
                audit = WormAuditLog(state_dir)

                # Snapshot live WPF window via Named Pipe IPC
                ipc_snap = cu._try_ipc(state_dir, "snapshot", {"hwnd": hwnd})
                self.assertIsNotNone(ipc_snap)
                self.assertTrue(ipc_snap["ok"])
                snap = json.loads(ipc_snap["resultJson"])
                cu.save_snapshot_and_render(state_dir, snap)

                def _status_text() -> str:
                    ipc_s = cu._try_ipc(state_dir, "snapshot", {"hwnd": hwnd})
                    s = json.loads(ipc_s["resultJson"])
                    el = next((e for e in s["elements"] if e.get("automationId") == "StatusBanner"), None)
                    return str((el or {}).get("name") or "")

                # 1. Ctrl+S ScanCode hotkey
                r_ctrl_s = cu._execute_key_action(state_dir, audit, "Ctrl+S", mode="hotkey", hwnd=hwnd, settle_timeout_ms=300)
                self.assertTrue(r_ctrl_s.get("ok"), r_ctrl_s)
                self.assertEqual(_status_text(), "KeyEvent: Ctrl+S")

                # 2. Alt+Left ExtendedKey + SystemKey hotkey
                r_alt_left = cu._execute_key_action(state_dir, audit, "Alt+Left", mode="hotkey", hwnd=hwnd, settle_timeout_ms=300)
                self.assertTrue(r_alt_left.get("ok"), r_alt_left)
                self.assertEqual(_status_text(), "KeyEvent: Alt+Left")

                # 3. Delete L2 gate -> HALTED without approved, Delete ExtendedKey works with approved=True
                r_del_blocked = cu._execute_key_action(state_dir, audit, "Delete", mode="press_key", hwnd=hwnd, approved=False)
                self.assertFalse(r_del_blocked.get("ok"))
                self.assertEqual(r_del_blocked.get("status"), "HALTED_L2_CONFIRM_REQUIRED")

                r_del_ok = cu._execute_key_action(state_dir, audit, "Delete", mode="press_key", hwnd=hwnd, approved=True, settle_timeout_ms=300)
                self.assertTrue(r_del_ok.get("ok"), r_del_ok)
                self.assertEqual(_status_text(), "KeyEvent: Delete")

                # 4. Enter press_key
                r_enter = cu._execute_key_action(state_dir, audit, "Enter", mode="press_key", hwnd=hwnd, settle_timeout_ms=300)
                self.assertTrue(r_enter.get("ok"), r_enter)
                self.assertEqual(_status_text(), "KeyEvent: Enter")

                # 5. Refresh snapshot -> type_text Vietnamese + UTF-16 surrogate Emoji on RecipientInput
                fresh_snap = json.loads(cu._try_ipc(state_dir, "snapshot", {"hwnd": hwnd})["resultJson"])
                cu.save_snapshot_and_render(state_dir, fresh_snap)
                rec_el = next(e for e in fresh_snap["elements"] if e.get("automationId") == "RecipientInput")

                unicode_payload = "Xin chào Việt Nam 🚀"
                r_type = cu._execute_single_action(
                    state_dir, audit, rec_el["refId"], "type_text", unicode_payload, approved=False, require_fg=False
                )
                self.assertTrue(r_type.get("ok"), r_type)

                post_snap = json.loads(cu._try_ipc(state_dir, "snapshot", {"hwnd": hwnd})["resultJson"])
                rec_after = next(e for e in post_snap["elements"] if e.get("automationId") == "RecipientInput")
                self.assertEqual(rec_after.get("valuePreview"), unicode_payload)

                # 6. Native latency benchmark (< 50ms/key over Named Pipe IPC with settleTimeoutMs=0)
                latencies = []
                for _ in range(5):
                    t0 = time.perf_counter()
                    ipc_k = cu._try_ipc(state_dir, "key_act", {
                        "hwnd": hwnd,
                        "expectedPid": pid,
                        "mode": "hotkey",
                        "keysOrText": "Ctrl+S",
                        "repeat": 1,
                        "intervalMs": 0,
                        "requireForeground": False,
                        "allowActivate": True,
                        "settleTimeoutMs": 0,
                        "approved": False,
                    })
                    latencies.append((time.perf_counter() - t0) * 1000.0)
                    self.assertIsNotNone(ipc_k)
                    kdata = json.loads(ipc_k["resultJson"])
                    self.assertTrue(kdata.get("ok"), kdata)

                avg_key_ms = sum(latencies) / len(latencies)
                self.assertLess(avg_key_ms, 50.0, f"Expected avg key latency < 50ms, got {avg_key_ms:.2f}ms ({latencies})")

                # 7. Verify zero stuck modifier keys via GetAsyncKeyState
                user32 = ctypes.windll.user32
                for vk_name, vk in (("VK_CONTROL", 0x11), ("VK_SHIFT", 0x10), ("VK_MENU", 0x12), ("VK_LWIN", 0x5B)):
                    state_bits = user32.GetAsyncKeyState(vk)
                    self.assertEqual(state_bits & 0x8000, 0, f"Modifier {vk_name} remained pressed after SendInput")
            finally:
                _stop_wpf_and_daemon(app_proc, daemon_proc)

    def test_pip_isolation_kill_switch_and_error_codes_native(self) -> None:
        self.assertTrue(ENGINE_EXE.exists())
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            app_proc = None
            daemon_proc = None
            try:
                app_proc, ready, daemon_proc, _ = _start_wpf_and_daemon(state_dir)
                hwnd = ready["hwnd"]
                pid = int(ready["pid"])

                # Error codes: TEXT_TOO_LONG & INVALID_KEY_SPEC & L3 native rejection
                ipc_long = cu._try_ipc(state_dir, "key_act", {
                    "hwnd": hwnd, "expectedPid": pid, "mode": "type_text", "keysOrText": "a" * 2049,
                })
                self.assertEqual(json.loads(ipc_long["resultJson"]).get("status"), "TEXT_TOO_LONG")

                ipc_bad = cu._try_ipc(state_dir, "key_act", {
                    "hwnd": hwnd, "expectedPid": pid, "mode": "hotkey", "keysOrText": "Ctrl+NoSuchKey99",
                })
                self.assertEqual(json.loads(ipc_bad["resultJson"]).get("status"), "INVALID_KEY_SPEC")

                ipc_l3 = cu._try_ipc(state_dir, "key_act", {
                    "hwnd": hwnd, "expectedPid": pid, "mode": "hotkey", "keysOrText": "Win+Alt+K", "approved": True,
                })
                self.assertEqual(json.loads(ipc_l3["resultJson"]).get("status"), "DENIED_L3")

                # PiP isolation fence blocks unattached window
                ipc_pip_start = cu._try_ipc(state_dir, "pip", {"action": "start", "mode": "job_window_fence"})
                self.assertTrue(ipc_pip_start["ok"], ipc_pip_start)

                ipc_pip_blocked = cu._try_ipc(state_dir, "key_act", {
                    "hwnd": hwnd, "expectedPid": pid, "mode": "hotkey", "keysOrText": "Ctrl+S", "settleTimeoutMs": 0,
                })
                self.assertEqual(json.loads(ipc_pip_blocked["resultJson"]).get("status"), "PIP_ISOLATION_VIOLATION")

                cu._try_ipc(state_dir, "pip", {"action": "stop", "killApps": False})

                # Kill-Switch blocks keyboard execution
                (state_dir / "KILL_SWITCH").write_text("1", encoding="utf-8")
                ipc_killed = cu._try_ipc(state_dir, "key_act", {
                    "hwnd": hwnd, "expectedPid": pid, "mode": "hotkey", "keysOrText": "Ctrl+S", "settleTimeoutMs": 0,
                })
                self.assertEqual(json.loads(ipc_killed["resultJson"]).get("status"), "KILLED_BY_USER")
            finally:
                _stop_wpf_and_daemon(app_proc, daemon_proc)

    def test_compiled_skill_replay_with_hotkey_and_l2_heal_refusal(self) -> None:
        self.assertTrue(ENGINE_EXE.exists())
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            app_proc = None
            daemon_proc = None
            try:
                app_proc, ready, daemon_proc, _ = _start_wpf_and_daemon(state_dir)
                hwnd = ready["hwnd"]
                audit = WormAuditLog(state_dir)
                rec = TraceRecorder(state_dir)
                trace_ids = []

                for recipient_val in ("Alice", "Bob"):
                    # Reset status via Enter first so transition to KeyEvent: Ctrl+S is always a delta
                    cu._execute_key_action(state_dir, audit, "Enter", mode="press_key", hwnd=hwnd, settle_timeout_ms=150)

                    rec.start_trace(label=f"save_{recipient_val}")
                    snap_dict = json.loads(cu._try_ipc(state_dir, "snapshot", {"hwnd": hwnd})["resultJson"])
                    cu.save_snapshot_and_render(state_dir, snap_dict)
                    rec_el = next(e for e in snap_dict["elements"] if e.get("automationId") == "RecipientInput")

                    r1 = cu._execute_single_action(state_dir, audit, rec_el["refId"], "set_value", recipient_val, approved=False, require_fg=False)
                    self.assertTrue(r1.get("ok"), r1)
                    r2 = cu._execute_key_action(state_dir, audit, "Ctrl+S", mode="hotkey", hwnd=hwnd, settle_timeout_ms=300)
                    self.assertTrue(r2.get("ok"), r2)

                    ended = rec.end_trace()
                    self.assertTrue(ended.get("ok"), ended)
                    trace_ids.append(ended["traceId"])

                traces = rec.get_traces_by_ids(trace_ids)
                skill = compile_skill_from_traces("type_and_ctrl_s", traces, description="Fill recipient and Ctrl+S")
                self.assertEqual(skill["inputSchema"]["required"], ["arg_0"])
                self.assertFalse(skill["requiresApproval"])
                self.assertEqual(skill["steps"][1]["action"], "hotkey")
                self.assertEqual(skill["steps"][1]["valTemplate"], "Ctrl+S")
                self.assertEqual(skill["steps"][1]["postcondition"]["kind"], "text_contains")
                self.assertIn("Ctrl+S", skill["steps"][1]["postcondition"]["expected"])

                from daemon.skill_compiler import SkillStore
                SkillStore(state_dir).save(skill)

                # Reset StatusBanner away from Ctrl+S before replay
                cu._execute_key_action(state_dir, audit, "Enter", mode="press_key", hwnd=hwnd, settle_timeout_ms=150)

                replay_res = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="type_and_ctrl_s",
                    args={"arg_0": "Charlie"},
                    hwnd=hwnd,
                    ipc_caller=cu._try_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                )
                self.assertTrue(replay_res.get("ok"), replay_res)
                self.assertEqual(replay_res.get("llmTokens"), 0)
                self.assertLess(replay_res.get("avgStepMs", 999.0), 100.0)

                final_snap = json.loads(cu._try_ipc(state_dir, "snapshot", {"hwnd": hwnd})["resultJson"])
                rec_after = next(e for e in final_snap["elements"] if e.get("automationId") == "RecipientInput")
                banner_after = next(e for e in final_snap["elements"] if e.get("automationId") == "StatusBanner")
                self.assertEqual(rec_after.get("valuePreview"), "Charlie")
                self.assertEqual(banner_after.get("name"), "KeyEvent: Ctrl+S")

                # Verify L2 hotkey compilation marks requiresApproval=True and SelfHealer refuses L2 keyboard step
                l2_traces = [
                    {
                        "traceId": f"t_{idx}",
                        "targetWindow": {"source": "desktop", "processName": "CuEngine.exe", "title": "CuTransferWorkflowApp", "origin": ""},
                        "steps": [
                            {
                                "stepIndex": 0,
                                "source": "uia",
                                "action": "press_key",
                                "val": "Delete",
                                "policyLevel": "L2",
                                "locator": {"automationId": "", "controlType": "Window", "name": "CuTransferWorkflowApp"},
                                "postTextChanges": [],
                                "postWindowTitle": "CuTransferWorkflowApp",
                            }
                        ],
                    }
                    for idx in range(2)
                ]
                l2_skill = compile_skill_from_traces("delete_hotkey_skill", l2_traces)
                self.assertTrue(l2_skill["requiresApproval"])
                heal_res = attempt_heal(state_dir, hwnd, l2_skill["targetWindow"], l2_skill["steps"][0], "Delete")
                self.assertFalse(heal_res["healed"])
                self.assertEqual(heal_res["status"], "HEAL_REQUIRES_HUMAN_L2")
            finally:
                _stop_wpf_and_daemon(app_proc, daemon_proc)

    def test_browser_cdp_keyboard_native_host_and_extension_contract(self) -> None:
        bg_js = (ROOT_DIR / "browser-extension" / "background.js").read_text(encoding="utf-8")
        self.assertNotIn("Runtime.enable", bg_js)
        for token in ("CDP_KEY_MAP", "dispatchCdpKeyCombo", "Input.dispatchKeyEvent", "Input.insertText", "browser_key", "blessedGroupIds", "verifyTargetOrigin"):
            self.assertIn(token, bg_js)

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            req_dir = state_dir / "browser_ipc" / "requests"
            resp_dir = state_dir / "browser_ipc" / "responses"
            req_dir.mkdir(parents=True, exist_ok=True)
            resp_dir.mkdir(parents=True, exist_ok=True)
            key = secrets.token_bytes(32)
            (state_dir / "session.key").write_text(key.hex(), encoding="utf-8")

            forwarded = []

            def fake_send(env: dict) -> dict:
                forwarded.append(env)
                return {"ok": True, "resultJson": json.dumps({"ok": True, "status": "CHANGED"})}

            def _roundtrip(payload: dict) -> dict:
                env = _make_signed_browser_env(key, "browser_key", payload)
                (req_dir / f"{env['id']}.json").write_text(json.dumps(env), encoding="utf-8")
                browser_poll_once(state_dir, send_to_ext_fn=fake_send)
                raw_resp = json.loads((resp_dir / f"{env['id']}.json").read_text(encoding="utf-8"))
                return json.loads(raw_resp["resultJson"]) if raw_resp.get("resultJson") else raw_resp

            # 1. Missing origin
            self.assertEqual(_roundtrip({"tabId": 1, "mode": "hotkey", "keys": "Ctrl+F"}).get("status"), "MISSING_EXPECTED_ORIGIN")

            # 2. L3 Win+Alt+K denied
            self.assertEqual(
                _roundtrip({"tabId": 1, "expectedOrigin": "https://example.com", "mode": "hotkey", "keys": "Win+Alt+K", "approved": True}).get("status"),
                "DENIED_L3",
            )

            # 3. L2 Ctrl+W halted without approved, allowed with approved=True
            self.assertEqual(
                _roundtrip({"tabId": 1, "expectedOrigin": "https://example.com", "mode": "hotkey", "keys": "Ctrl+W"}).get("status"),
                "HALTED_L2_CONFIRM_REQUIRED",
            )
            self.assertEqual(
                _roundtrip({"tabId": 1, "expectedOrigin": "https://example.com", "mode": "hotkey", "keys": "Ctrl+W", "approved": True}).get("status"),
                "CHANGED",
            )

            # 4. L0 Ctrl+F allowed
            self.assertEqual(
                _roundtrip({"tabId": 1, "expectedOrigin": "https://example.com", "mode": "hotkey", "keys": "Ctrl+F"}).get("status"),
                "CHANGED",
            )
            self.assertEqual(len(forwarded), 2)

            # 5. PAUSED_FOR_HUMAN & KILL_SWITCH
            set_paused_for_human(state_dir, {"reason_code": "CAPTCHA", "detail": "Captcha active"})
            self.assertEqual(
                _roundtrip({"tabId": 1, "expectedOrigin": "https://example.com", "mode": "hotkey", "keys": "Ctrl+F"}).get("status"),
                "PAUSED_FOR_HUMAN",
            )
            (state_dir / "KILL_SWITCH").write_text("1", encoding="utf-8")
            self.assertEqual(
                _roundtrip({"tabId": 1, "expectedOrigin": "https://example.com", "mode": "hotkey", "keys": "Ctrl+F"}).get("status"),
                "KILLED_BY_USER",
            )


if __name__ == "__main__":
    unittest.main()
