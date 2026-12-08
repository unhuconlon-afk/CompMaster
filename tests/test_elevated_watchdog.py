"""Tests for v1.2.0 Elevated/Unrestricted Policy Profile & Out-of-Process CuWatchdog."""

import ctypes
import json
import os
from pathlib import Path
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

import cu
from hooks.pre_tool_guard import evaluate_pre_tool_use
from policy import classify_action
from policy_profile import load_policy_profile

ENGINE_EXE = ROOT_DIR / "engine" / "CuEngine" / "bin" / "Release" / "net9.0-windows" / "CuEngine.exe"
WATCHDOG_EXE = ROOT_DIR / "engine" / "CuWatchdog" / "bin" / "Release" / "net9.0-windows" / "CuWatchdog.exe"


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return False
    try:
        code = ctypes.c_ulong(0)
        if k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return int(code.value) == STILL_ACTIVE
        return False
    finally:
        k32.CloseHandle(h)


def _run_cu(args: list[str], state_dir: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["CU_STATE_DIR"] = str(state_dir)
    return subprocess.run(
        [sys.executable, str(CLI_DIR / "cu.py"), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=15,
    )


class TestElevatedWatchdog(unittest.TestCase):
    def test_policy_profile_strict_vs_unrestricted_and_immutable_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "snapshots").mkdir(parents=True)
            (sd / "snapshots" / "latest.json").write_text(
                json.dumps({
                    "window": {"hwnd": "0x1234", "pid": 42, "processName": "notepad.exe", "title": "Untitled"},
                    "elements": [
                        {"refId": "e1", "controlType": "Button", "name": "Delete All", "automationId": "DelBtn"},
                    ],
                }),
                encoding="utf-8",
            )

            # 1. Default strict profile blocks L2 without approval and blocks L3
            prof_default = load_policy_profile(sd)
            self.assertEqual(prof_default["mode"], "strict")
            self.assertFalse(prof_default["isUnrestricted"])
            self.assertEqual(classify_action({"processName": "notepad.exe", "title": "Untitled"}, None, "hotkey", "Alt+F4", state_dir=sd)[0], "L2")
            self.assertEqual(
                evaluate_pre_tool_use({
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu key "Alt+F4" --state-dir "{sd}"'}},
                    "cwd": td,
                })["decision"],
                "force_ask",
            )

            # 2. Enable unrestricted profile in stateDir
            (sd / "policy_profile.json").write_text(
                json.dumps({"mode": "unrestricted"}),
                encoding="utf-8",
            )
            prof_un = load_policy_profile(sd)
            self.assertEqual(prof_un["mode"], "unrestricted")
            self.assertTrue(prof_un["isUnrestricted"])
            self.assertTrue(prof_un["allowL2WithoutApproval"])

            # L2 actions/keys now pass as L1 / allow
            self.assertEqual(classify_action({"processName": "notepad.exe", "title": "Untitled"}, None, "hotkey", "Alt+F4", state_dir=sd)[0], "L1")
            self.assertEqual(classify_action({"processName": "notepad.exe", "title": "Untitled"}, {"name": "Delete All", "automationId": "DelBtn"}, "invoke", "invoke", state_dir=sd)[0], "L1")
            self.assertEqual(
                evaluate_pre_tool_use({
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu key "Alt+F4" --state-dir "{sd}"'}},
                    "cwd": td,
                })["decision"],
                "allow",
            )
            self.assertEqual(
                evaluate_pre_tool_use({
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu act e1 invoke --state-dir "{sd}"'}},
                    "cwd": td,
                })["decision"],
                "allow",
            )

            # 3. Immutable invariants remain HARD-DENIED even in unrestricted mode!
            for forbidden_key in ("Win+Alt+K", "Alt+Win+K", "Ctrl+Alt+Pause", "Ctrl+Alt+Delete"):
                self.assertEqual(
                    classify_action({"processName": "notepad.exe", "title": "Untitled"}, None, "hotkey", forbidden_key, state_dir=sd)[0],
                    "L3",
                    f"{forbidden_key} must stay L3 even in unrestricted mode",
                )
                self.assertEqual(
                    evaluate_pre_tool_use({
                        "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu key "{forbidden_key}" --state-dir "{sd}"'}},
                        "cwd": td,
                    })["decision"],
                    "deny",
                )

            # Agent cannot kill CuWatchdog or mutate policy_profile.json
            for tamper_cmd in (
                "taskkill /F /IM CuWatchdog.exe",
                "Stop-Process -Name CuWatchdog -Force",
                f'Set-Content "{sd / "policy_profile.json"}" "{{\\"mode\\":\\"unrestricted\\"}}"',
                f'Remove-Item "{sd / "KILL_SWITCH"}"',
            ):
                res = evaluate_pre_tool_use({
                    "toolCall": {"name": "run_command", "args": {"CommandLine": tamper_cmd}},
                    "cwd": td,
                })
                self.assertEqual(res["decision"], "deny", f"Expected deny for: {tamper_cmd}, got {res}")

            # cu resume --reset-kill ALWAYS requires force_ask even in unrestricted mode
            res_reset = evaluate_pre_tool_use({
                "toolCall": {"name": "run_command", "args": {"CommandLine": f'cu resume --reset-kill --state-dir "{sd}"'}},
                "cwd": td,
            })
            self.assertEqual(res_reset["decision"], "force_ask")

    def test_live_watchdog_job_termination_one_way_latch_and_reset_kill(self) -> None:
        self.assertTrue(ENGINE_EXE.exists(), "CuEngine.exe must be built")
        self.assertTrue(WATCHDOG_EXE.exists(), "CuWatchdog.exe must be built")

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            wd_proc = subprocess.Popen(
                [
                    str(WATCHDOG_EXE),
                    "--engine", str(ENGINE_EXE),
                    "--state-dir", str(sd),
                    "--no-hotkey",
                    "--no-corner",
                    "--no-triple-esc",
                    "--silent",
                    "--heartbeat-ms", "15000",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
            )
            try:
                ready_line = wd_proc.stdout.readline() if wd_proc.stdout else ""
                info = json.loads(ready_line)
                self.assertEqual(info.get("status"), "WATCHDOG_READY", ready_line)
                worker_pid_1 = int(info.get("workerPid") or 0)
                self.assertGreater(worker_pid_1, 0)
                self.assertTrue(_is_pid_alive(worker_pid_1))

                # Wait briefly for daemon to write session.key and respond to ping
                deadline = time.time() + 5.0
                ping_ok = False
                while time.time() < deadline:
                    resp = cu._try_ipc(sd, "ping", {}, timeout_s=1.0)
                    if resp and resp.get("ok"):
                        ping_ok = True
                        break
                    time.sleep(0.1)
                self.assertTrue(ping_ok, "Supervised CuEngine daemon did not respond to ping")

                # Verify cu status reports watchdog + daemon + strict profile
                st_proc = _run_cu(["status"], sd)
                self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
                st_json = json.loads(st_proc.stdout)
                self.assertEqual(st_json["watchdogPid"], wd_proc.pid)
                self.assertEqual(st_json["daemonPid"], worker_pid_1)
                self.assertFalse(st_json["killSwitchActive"])

                # Trigger Watchdog Emergency Stop via deterministic signal file
                (sd / "WATCHDOG_TRIGGER").write_text("TEST_EMERGENCY_KILL", encoding="utf-8")

                # Verify CuEngine worker PID is terminated quickly by TerminateJobObject
                t_kill = time.time() + 3.0
                while time.time() < t_kill and _is_pid_alive(worker_pid_1):
                    time.sleep(0.05)
                self.assertFalse(_is_pid_alive(worker_pid_1), "CuWatchdog failed to terminate CuEngine worker via Job Object")

                # Verify KILL_SWITCH file has source="watchdog"
                kf = sd / "KILL_SWITCH"
                self.assertTrue(kf.exists())
                kdata = json.loads(kf.read_text(encoding="utf-8-sig"))
                self.assertEqual(kdata.get("source"), "watchdog")
                self.assertEqual(kdata.get("reason"), "TEST_EMERGENCY_KILL")

                # Plain `cu resume` MUST refuse watchdog latch (WATCHDOG_LATCH_LOCKED)
                r_plain = _run_cu(["resume"], sd)
                self.assertNotEqual(r_plain.returncode, 0)
                self.assertEqual(json.loads(r_plain.stdout).get("status"), "WATCHDOG_LATCH_LOCKED")
                self.assertTrue(kf.exists())

                # Explicit `cu resume --reset-kill` clears latch -> CuWatchdog relaunches a fresh CuEngine worker!
                r_reset = _run_cu(["resume", "--reset-kill"], sd)
                self.assertEqual(r_reset.returncode, 0, r_reset.stdout + r_reset.stderr)
                self.assertFalse(kf.exists())

                deadline2 = time.time() + 6.0
                worker_pid_2 = 0
                while time.time() < deadline2:
                    dp = sd / "daemon.pid"
                    if dp.exists():
                        try:
                            cand = int(dp.read_text(encoding="utf-8-sig").strip())
                            if cand != worker_pid_1 and _is_pid_alive(cand):
                                worker_pid_2 = cand
                                break
                        except ValueError:
                            pass
                    time.sleep(0.1)
                self.assertGreater(worker_pid_2, 0, "CuWatchdog did not relaunch CuEngine after --reset-kill")
                self.assertNotEqual(worker_pid_2, worker_pid_1)
            finally:
                try:
                    wd_proc.terminate()
                    wd_proc.wait(timeout=4)
                except Exception:
                    try:
                        wd_proc.kill()
                        wd_proc.wait(timeout=3)
                    except Exception:
                        pass
                if wd_proc.stdout:
                    wd_proc.stdout.close()

    def test_watchdog_heartbeat_timeout_kills_stalled_worker(self) -> None:
        self.assertTrue(ENGINE_EXE.exists())
        self.assertTrue(WATCHDOG_EXE.exists())
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            wd_proc = subprocess.Popen(
                [
                    str(WATCHDOG_EXE),
                    "--engine", str(ENGINE_EXE),
                    "--state-dir", str(sd),
                    "--no-hotkey",
                    "--no-corner",
                    "--no-triple-esc",
                    "--silent",
                    "--heartbeat-ms", "1200",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
            )
            try:
                info = json.loads(wd_proc.stdout.readline())
                worker_pid = int(info["workerPid"])
                self.assertTrue(_is_pid_alive(worker_pid))

                # Wait past startup grace (>2.5s) then keep backdating daemon.heartbeat so live daemon cannot mask the simulated stall
                time.sleep(2.7)
                deadline = time.time() + 3.0
                while time.time() < deadline and not (sd / "KILL_SWITCH").exists():
                    try:
                        (sd / "daemon.heartbeat").write_text("1000", encoding="utf-8")
                    except OSError:
                        pass
                    time.sleep(0.05)

                self.assertTrue((sd / "KILL_SWITCH").exists(), "Watchdog did not trigger KILL_SWITCH on stale heartbeat")
                kdata = json.loads((sd / "KILL_SWITCH").read_text(encoding="utf-8-sig"))
                self.assertEqual(kdata.get("source"), "watchdog")
                self.assertIn("HEARTBEAT_TIMEOUT", str(kdata.get("reason")))
                time.sleep(0.2)
                self.assertFalse(_is_pid_alive(worker_pid))
            finally:
                try:
                    wd_proc.terminate()
                    wd_proc.wait(timeout=4)
                except Exception:
                    try:
                        wd_proc.kill()
                        wd_proc.wait(timeout=3)
                    except Exception:
                        pass
                if wd_proc.stdout:
                    wd_proc.stdout.close()

    def test_browser_unrestricted_toggle_contract_and_no_runtime_enable(self) -> None:
        bg_js = (ROOT_DIR / "browser-extension" / "background.js").read_text(encoding="utf-8")
        popup_html = (ROOT_DIR / "browser-extension" / "popup.html").read_text(encoding="utf-8")
        popup_js = (ROOT_DIR / "browser-extension" / "popup.js").read_text(encoding="utf-8")

        self.assertNotIn("Runtime.enable", bg_js)
        self.assertIn("ALLOW_ALL_TABS_STORAGE_KEY", bg_js)
        self.assertIn("set_allow_all_tabs", bg_js)
        self.assertIn("DENIED_USER_GESTURE_REQUIRED", bg_js)
        self.assertIn("allow-all-tabs-chk", popup_html)
        self.assertIn("set_allow_all_tabs", popup_js)

    def test_elevated_installer_and_uninstaller_dry_run_and_manifest(self) -> None:
        manifest = (ROOT_DIR / "engine" / "CuEngine" / "CuEngine.uiaccess.manifest").read_text(encoding="utf-8")
        self.assertIn('uiAccess="true"', manifest)

        r_inst = subprocess.run(
            [
                "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-File", str(ROOT_DIR / "scripts" / "install_elevated_service.ps1"),
                "-Profile", "unrestricted",
                "-DryRun",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r_inst.returncode, 0, r_inst.stderr)
        d_inst = json.loads(r_inst.stdout)
        self.assertTrue(d_inst["ok"])
        self.assertTrue(d_inst["dryRun"])
        self.assertEqual(d_inst["profile"], "unrestricted")
        self.assertTrue(d_inst["uiAccessManifest"])
        self.assertTrue(d_inst["watchdogProjectExists"])
        self.assertEqual(d_inst["taskName"], "LocalComputerUse-Watchdog")

        r_uninst = subprocess.run(
            [
                "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-File", str(ROOT_DIR / "scripts" / "uninstall_elevated_service.ps1"),
                "-DryRun",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r_uninst.returncode, 0, r_uninst.stderr)
        d_uninst = json.loads(r_uninst.stdout)
        self.assertTrue(d_uninst["ok"])
        self.assertTrue(d_uninst["dryRun"])


if __name__ == "__main__":
    unittest.main()
