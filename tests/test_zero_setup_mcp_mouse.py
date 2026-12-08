"""Tests for v1.3.0 Zero-Setup MCP Server, Mouse Engine, Global Hotkey & Launcher."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT_DIR / "cli"
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from audit_worm import WormAuditLog
import cu
from daemon.tier1_browser.human_takeover import clear_paused_for_human, set_paused_for_human
from hooks.pre_tool_guard import evaluate_pre_tool_use
from package_plugin import build_plugin_package, validate_plugin_package
from policy import classify_launch_action, classify_mouse_action

ENGINE_EXE = ROOT_DIR / "engine" / "CuEngine" / "bin" / "Release" / "net9.0-windows" / "CuEngine.exe"


def _start_wpf_and_daemon(state_dir: Path):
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


def _rpc_send(proc: subprocess.Popen, payload: dict) -> None:
    line = json.dumps(payload, separators=(",", ":")) + "\n"
    assert proc.stdin is not None
    proc.stdin.write(line.encode("utf-8"))
    proc.stdin.flush()


def _rpc_recv(proc: subprocess.Popen) -> dict:
    assert proc.stdout is not None
    raw = proc.stdout.readline()
    if not raw:
        raise AssertionError("MCP server closed stdout unexpectedly")
    return json.loads(raw.decode("utf-8"))


class TestZeroSetupMcpMouse(unittest.TestCase):
    def test_cuengine_selftest_mouse_passes(self) -> None:
        proc = subprocess.run([str(ENGINE_EXE), "selftest-mouse"], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["inputStructSize"], 40)
        self.assertEqual(report["virtualOriginNorm"], {"x": 0, "y": 0})
        self.assertEqual(report["virtualMaxNorm"], {"x": 65535, "y": 65535})
        self.assertEqual(report["clickEvents"], 3)
        self.assertTrue(report["rightClickHasRightFlags"])
        self.assertTrue(report["wheelDataSignedInt"])

    def test_mouse_engine_actions_and_security_fences(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            app_proc, ready, daemon_proc, _ = _start_wpf_and_daemon(sd)
            old_env = os.environ.get("CU_STATE_DIR")
            os.environ["CU_STATE_DIR"] = str(sd)
            try:
                hwnd = ready["hwnd"]
                ipc_s = cu._try_ipc(sd, "snapshot", {"hwnd": hwnd})
                self.assertIsNotNone(ipc_s)
                snap = json.loads(ipc_s["resultJson"])
                bounds = snap["window"]["bounds"]
                cx = int(bounds["x"] + bounds["w"] * 0.5)
                cy = int(bounds["y"] + bounds["h"] * 0.5)

                audit = WormAuditLog(sd)
                for m_act in ("move", "hover", "click", "right_click", "double_click", "scroll"):
                    res = cu._execute_mouse_action(sd, audit, m_act, cx, cy, delta=-2, hwnd=hwnd)
                    self.assertTrue(res.get("ok"), f"{m_act} failed: {res}")

                drag_res = cu._execute_mouse_action(sd, audit, "drag", cx, cy, end_x=cx + 25, end_y=cy + 10, steps=4, hwnd=hwnd)
                self.assertTrue(drag_res.get("ok"), drag_res)

                # PAUSED_FOR_HUMAN blocks mouse
                set_paused_for_human(sd, {"reason_code": "HUMAN_CAPTCHA", "detail": "Captcha pause"})
                paused_res = cu._execute_mouse_action(sd, audit, "click", cx, cy, hwnd=hwnd)
                self.assertFalse(paused_res["ok"])
                self.assertEqual(paused_res["status"], "PAUSED_FOR_HUMAN")
                clear_paused_for_human(sd)

                # KILL_SWITCH blocks mouse
                (sd / "KILL_SWITCH").write_text("{}", encoding="utf-8")
                kill_res = cu._execute_mouse_action(sd, audit, "click", cx, cy, hwnd=hwnd)
                self.assertFalse(kill_res["ok"])
                self.assertEqual(kill_res["status"], "KILLED_BY_USER")
                (sd / "KILL_SWITCH").unlink()

                # PiP Isolation blocks mouse targeting a window not in PiP allowedWindows
                pip_start = cu._try_ipc(sd, "pip", {"action": "start", "mode": "job_window_fence"})
                self.assertTrue(pip_start and pip_start.get("ok"))
                pip_blocked = cu._execute_mouse_action(sd, audit, "click", cx, cy, hwnd=hwnd)
                self.assertFalse(pip_blocked["ok"])
                self.assertEqual(pip_blocked["status"], "PIP_ISOLATION_VIOLATION")
                cu._try_ipc(sd, "pip", {"action": "stop"})

                # Hook L3 check on mouse targeting 1Password window in latest.json
                (sd / "snapshots").mkdir(parents=True, exist_ok=True)
                (sd / "snapshots" / "latest.json").write_text(
                    json.dumps({"window": {"hwnd": "0x99", "pid": 9, "processName": "1Password.exe", "title": "Vault"}, "elements": []}),
                    encoding="utf-8",
                )
                hk = evaluate_pre_tool_use({
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu mouse click --x 10 --y 10 --state-dir "{sd}"'}},
                    "cwd": td,
                })
                self.assertEqual(hk["decision"], "deny")
                self.assertEqual(classify_mouse_action("move")[0], "L0")
                self.assertEqual(classify_mouse_action("right_click")[0], "L1")
            finally:
                if old_env is None:
                    os.environ.pop("CU_STATE_DIR", None)
                else:
                    os.environ["CU_STATE_DIR"] = old_env
                daemon_proc.terminate()
                daemon_proc.wait(timeout=5)
                for stream in (daemon_proc.stdin, daemon_proc.stdout, daemon_proc.stderr):
                    if stream:
                        try:
                            stream.close()
                        except Exception:
                            pass
                if app_proc.stdin:
                    try:
                        app_proc.stdin.write("EXIT\n")
                        app_proc.stdin.flush()
                    except Exception:
                        pass
                app_proc.terminate()
                app_proc.wait(timeout=5)
                for stream in (app_proc.stdin, app_proc.stdout, app_proc.stderr):
                    if stream:
                        try:
                            stream.close()
                        except Exception:
                            pass

    def test_global_hotkey_without_target_window_and_l3_pip_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            daemon_proc = subprocess.Popen(
                [str(ENGINE_EXE), "daemon", "--state-dir", str(sd)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
            )
            ready = json.loads(daemon_proc.stdout.readline())
            self.assertEqual(ready.get("status"), "DAEMON_READY")
            old_env = os.environ.get("CU_STATE_DIR")
            os.environ["CU_STATE_DIR"] = str(sd)
            try:
                audit = WormAuditLog(sd)
                # Global F15 press reaches SendInput without WINDOW_NOT_FOUND.
                # Note: on real desktop it returns ok=True; inside restricted headless sandbox Win32 UIPI denies global SendInput (win32=5).
                res_ok = cu._execute_key_action(sd, audit, "F15", mode="press_key", allow_global=True)
                self.assertNotEqual(res_ok.get("status"), "WINDOW_NOT_FOUND", res_ok)
                if not res_ok.get("ok"):
                    self.assertEqual(res_ok.get("status"), "SENDINPUT_BLOCKED", res_ok)

                # L3 kill-switch hotkey stays hard-blocked globally
                res_l3 = cu._execute_key_action(sd, audit, "Win+Alt+K", mode="hotkey", allow_global=True)
                self.assertFalse(res_l3["ok"])
                self.assertEqual(res_l3["status"], "DENIED_L3")

                # L2 hotkey requires approval in strict mode
                res_l2 = cu._execute_key_action(sd, audit, "Alt+F4", mode="hotkey", allow_global=True, approved=False)
                self.assertFalse(res_l2["ok"])
                self.assertEqual(res_l2["status"], "HALTED_L2_CONFIRM_REQUIRED")

                # PiP active blocks global hotkeys
                pip_start = cu._try_ipc(sd, "pip", {"action": "start", "mode": "job_window_fence"})
                self.assertTrue(pip_start and pip_start.get("ok"))
                res_pip = cu._execute_key_action(sd, audit, "F15", mode="press_key", allow_global=True)
                self.assertFalse(res_pip["ok"])
                self.assertEqual(res_pip["status"], "PIP_ISOLATION_VIOLATION")
                cu._try_ipc(sd, "pip", {"action": "stop"})
            finally:
                if old_env is None:
                    os.environ.pop("CU_STATE_DIR", None)
                else:
                    os.environ["CU_STATE_DIR"] = old_env
                daemon_proc.terminate()
                daemon_proc.wait(timeout=5)
                for stream in (daemon_proc.stdin, daemon_proc.stdout, daemon_proc.stderr):
                    if stream:
                        try:
                            stream.close()
                        except Exception:
                            pass

    def test_launch_policy_strict_vs_unrestricted_and_l3_denial(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            self.assertEqual(classify_launch_action("taskmgr", state_dir=sd)[0], "L1")
            self.assertEqual(classify_launch_action("notepad.exe", state_dir=sd)[0], "L1")
            self.assertEqual(classify_launch_action("powershell.exe", state_dir=sd)[0], "L2")
            self.assertEqual(classify_launch_action("1Password.exe", state_dir=sd)[0], "L3")
            self.assertEqual(classify_launch_action("CuWatchdog.exe", state_dir=sd)[0], "L3")

            hk_ps = evaluate_pre_tool_use({
                "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu launch powershell.exe --state-dir "{sd}"'}},
                "cwd": td,
            })
            self.assertEqual(hk_ps["decision"], "force_ask")

            hk_l3 = evaluate_pre_tool_use({
                "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu launch 1Password.exe --state-dir "{sd}"'}},
                "cwd": td,
            })
            self.assertEqual(hk_l3["decision"], "deny")

            audit = WormAuditLog(sd)
            res_l3 = cu._execute_launch_action(sd, audit, "1Password.exe")
            self.assertFalse(res_l3["ok"])
            self.assertEqual(res_l3["status"], "DENIED_L3")

            res_l2 = cu._execute_launch_action(sd, audit, "powershell.exe", approved=False)
            self.assertFalse(res_l2["ok"])
            self.assertEqual(res_l2["status"], "HALTED_L2_CONFIRM_REQUIRED")

            # Unrestricted profile allows shell launch as L1 while keeping L3 blocked
            (sd / "policy_profile.json").write_text(json.dumps({"mode": "unrestricted"}), encoding="utf-8")
            self.assertEqual(classify_launch_action("powershell.exe", state_dir=sd)[0], "L1")
            self.assertEqual(classify_launch_action("CuWatchdog.exe", state_dir=sd)[0], "L3")

    def test_mcp_stdio_protocol_handshake_tools_list_and_zero_stdout_pollution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            env = dict(os.environ)
            env["CU_STATE_DIR"] = str(sd)
            env["PYTHONUNBUFFERED"] = "1"
            proc = subprocess.Popen(
                [sys.executable, str(ROOT_DIR / "mcp" / "server.py")],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            try:
                _rpc_send(proc, {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test"}},
                })
                r1 = _rpc_recv(proc)
                self.assertEqual(r1["id"], 1)
                self.assertEqual(r1["result"]["protocolVersion"], "2025-03-26")
                self.assertEqual(r1["result"]["serverInfo"]["name"], "local-computer-use")

                _rpc_send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
                r2 = _rpc_recv(proc)
                self.assertEqual(r2, {"jsonrpc": "2.0", "id": 2, "result": {}})

                _rpc_send(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
                r3 = _rpc_recv(proc)
                tool_names = {t["name"] for t in r3["result"]["tools"]}
                self.assertEqual(
                    tool_names,
                    {"cu_status", "cu_state", "cu_act", "cu_mouse", "cu_key", "cu_launch", "cu_batch", "cu_crop", "cu_skill", "cu_pip", "cu_control", "cu_metrics"},
                )

                # cu_status with auto_start=false must not boot daemon
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "cu_status", "arguments": {"auto_start": False}}})
                r4 = _rpc_recv(proc)
                self.assertFalse(r4["result"]["isError"])
                st = json.loads(r4["result"]["content"][0]["text"])
                self.assertFalse(st["daemonRunning"])
                self.assertFalse((sd / "daemon.pid").exists())

                # Unapproved L2 control elevate must halt with HALTED_L2_CONFIRM_REQUIRED
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "cu_control", "arguments": {"action": "elevate", "approved": False}}})
                r5 = _rpc_recv(proc)
                self.assertTrue(r5["result"]["isError"])
                self.assertEqual(json.loads(r5["result"]["content"][0]["text"])["status"], "HALTED_L2_CONFIRM_REQUIRED")

                # Unknown tool returns clean structured error without crashing MCP server
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "cu_nonexistent", "arguments": {}}})
                r6 = _rpc_recv(proc)
                self.assertTrue(r6["result"]["isError"])
                self.assertEqual(json.loads(r6["result"]["content"][0]["text"])["status"], "UNKNOWN_TOOL")
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream:
                        try:
                            stream.close()
                        except Exception:
                            pass
                proc.wait(timeout=5)
                self.assertEqual(proc.returncode, 0)

    def test_mcp_lazy_bootstrap_and_kill_switch_respect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            env = dict(os.environ)
            env["CU_STATE_DIR"] = str(sd)
            env["PYTHONUNBUFFERED"] = "1"
            proc = subprocess.Popen(
                [sys.executable, str(ROOT_DIR / "mcp" / "server.py")],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            try:
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
                _rpc_recv(proc)
                self.assertFalse((sd / "watchdog.pid").exists())

                # First cu_state lazily starts CuWatchdog + CuEngine on stateDir
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "cu_state", "arguments": {}}})
                r2 = _rpc_recv(proc)
                self.assertIn("content", r2["result"])
                self.assertTrue((sd / "daemon.pid").exists())
                self.assertTrue((sd / "watchdog.pid").exists())

                # Verify cu_status shows daemonRunning=true and supervisedByWatchdog=true
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "cu_status", "arguments": {}}})
                r3 = _rpc_recv(proc)
                st = json.loads(r3["result"]["content"][0]["text"])
                self.assertTrue(st["daemonRunning"])
                self.assertTrue(st["daemonInfo"]["supervisedByWatchdog"])

                # Trigger kill switch via cu_control and verify KILL_SWITCH prevents execution/respawn
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "cu_control", "arguments": {"action": "kill"}}})
                r4 = _rpc_recv(proc)
                self.assertFalse(r4["result"]["isError"])

                _rpc_send(proc, {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "cu_mouse", "arguments": {"action": "move", "x": 10, "y": 10}}})
                r5 = _rpc_recv(proc)
                self.assertTrue(r5["result"]["isError"])
                self.assertEqual(json.loads(r5["result"]["content"][0]["text"])["status"], "KILLED_BY_USER")
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream:
                        try:
                            stream.close()
                        except Exception:
                            pass
                proc.wait(timeout=8)
                time.sleep(0.2)

    def test_package_plugin_bundles_mcp_config_and_server(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = build_plugin_package(Path(td), source_root=ROOT_DIR)
            self.assertTrue(res["ok"], res)
            zip_path = Path(res["zipPath"])
            val = validate_plugin_package(zip_path)
            self.assertTrue(val["ok"], val)
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = {n.split("/", 1)[1] for n in zf.namelist() if "/" in n}
                for expected in ("mcp_config.json", "mcp/server.py", "mcp/bootstrap.py", "plugin.json", "hooks.json"):
                    self.assertIn(expected, names)


if __name__ == "__main__":
    unittest.main()
