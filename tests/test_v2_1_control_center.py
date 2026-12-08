"""End-to-end verification tests for v2.1.0 Live Control Center, 3-Tier Safety & CuTray."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "cli") not in sys.path:
    sys.path.insert(0, str(ROOT / "cli"))

from audit_worm import WormAuditLog  # noqa: E402
from cu_mcp import lifecycle  # noqa: E402
from cu_mcp.control_center import create_control_center_server  # noqa: E402
from cu_mcp.tools.core import register as register_core_tools  # noqa: E402
from cu_mcp.registry import McpRegistry  # noqa: E402
from policy import classify_action  # noqa: E402
from policy_profile import (  # noqa: E402
    _get_boot_session_ms,
    load_policy_profile,
    write_local_policy_profile,
)
from token_telemetry import record_token_event  # noqa: E402


class _DummyBackend:
    pass


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict | None = None,
) -> tuple[int, bytes]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = dict(headers or {})
    if data is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


class TestV21PolicyProfile(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.sd = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_three_tier_modes_and_l2_l3_boundaries(self) -> None:
        # 1. Default strict: L2 asks/blocks, L3 blocks
        prof_strict = load_policy_profile(self.sd)
        self.assertEqual(prof_strict["mode"], "strict")
        self.assertFalse(prof_strict["allowL2WithoutApproval"])
        self.assertFalse(prof_strict["allowL3Targets"])

        lvl, _ = classify_action(
            {"processName": "chrome.exe", "title": "Gmail"},
            {"name": "Send", "controlType": "Button"},
            "click",
            state_dir=self.sd,
        )
        self.assertEqual(lvl, "L2")

        # 2. Turbo Safe: L2 bypassed -> L1, L3 password managers/secrets STILL L3, Watchdog STILL L3
        write_local_policy_profile(self.sd, "turbo")
        prof_turbo = load_policy_profile(self.sd)
        self.assertEqual(prof_turbo["mode"], "turbo")
        self.assertTrue(prof_turbo["isTurbo"])
        self.assertFalse(prof_turbo["isUnrestricted"])
        self.assertTrue(prof_turbo["allowL2WithoutApproval"])
        self.assertFalse(prof_turbo["allowL3Targets"])
        self.assertFalse(prof_turbo["allowUnrestrictedTier0"])

        lvl_send, _ = classify_action(
            {"processName": "chrome.exe", "title": "Gmail"},
            {"name": "Send", "controlType": "Button"},
            "click",
            state_dir=self.sd,
        )
        self.assertEqual(lvl_send, "L1")

        lvl_1p, _ = classify_action(
            {"processName": "1Password.exe", "title": "1Password Vault"},
            {"name": "Copy Password", "controlType": "Button"},
            "click",
            state_dir=self.sd,
        )
        self.assertEqual(lvl_1p, "L3")

        lvl_ssh, _ = classify_action(
            {"processName": "notepad.exe", "title": "id_rsa"},
            {"name": "C:\\Users\\Hi\\.ssh\\id_rsa", "controlType": "Edit"},
            "set_text",
            state_dir=self.sd,
        )
        self.assertEqual(lvl_ssh, "L3")

        lvl_wd, _ = classify_action(
            {"processName": "CuWatchdog.exe", "title": "CuWatchdog"},
            {"name": "Close", "controlType": "Button"},
            "click",
            state_dir=self.sd,
        )
        self.assertEqual(lvl_wd, "L3")

        # 3. Unrestricted: L2 and L3 allowed, BUT Watchdog & kill hotkeys remain immutable L3
        write_local_policy_profile(
            self.sd,
            "unrestricted",
            auto_revert_minutes=30,
            revert_on_reboot=True,
        )
        prof_unr = load_policy_profile(self.sd)
        self.assertEqual(prof_unr["mode"], "unrestricted")
        self.assertTrue(prof_unr["isUnrestricted"])
        self.assertTrue(prof_unr["allowL2WithoutApproval"])
        self.assertTrue(prof_unr["allowL3Targets"])
        self.assertIsNotNone(prof_unr["expiresAtUtc"])
        self.assertGreater(prof_unr["remainingSeconds"], 1700)

        lvl_wd_unr, _ = classify_action(
            {"processName": "CuWatchdog.exe", "title": "CuWatchdog"},
            {"name": "Close", "controlType": "Button"},
            "click",
            state_dir=self.sd,
        )
        self.assertEqual(lvl_wd_unr, "L3")

        lvl_hotkey_unr, _ = classify_action(
            {"processName": "notepad.exe", "title": "Untitled"},
            None,
            "hotkey",
            "Win+Alt+K",
            state_dir=self.sd,
        )
        self.assertEqual(lvl_hotkey_unr, "L3")

    def test_unrestricted_auto_reverts_on_timer_expiry(self) -> None:
        past_iso = (datetime.now(timezone.utc) - timedelta(seconds=15)).isoformat().replace("+00:00", "Z")
        prof_path = self.sd / "policy_profile.json"
        prof_path.write_text(
            json.dumps(
                {
                    "mode": "unrestricted",
                    "allowL2WithoutApproval": True,
                    "allowL3Targets": True,
                    "allowUnrestrictedTier0": True,
                    "expiresAtUtc": past_iso,
                    "revertOnReboot": True,
                }
            ),
            encoding="utf-8",
        )
        loaded = load_policy_profile(self.sd)
        self.assertEqual(loaded["mode"], "strict")
        self.assertFalse(loaded["allowL2WithoutApproval"])
        self.assertFalse(loaded["allowL3Targets"])
        self.assertEqual(loaded["autoRevertedReason"], "EXPIRED_TIMER")

        # Verify disk file was rewritten back to strict
        on_disk = json.loads(prof_path.read_text(encoding="utf-8-sig"))
        self.assertEqual(on_disk["mode"], "strict")
        self.assertFalse(on_disk["allowL2WithoutApproval"])

    def test_unrestricted_auto_reverts_on_simulated_reboot(self) -> None:
        boot_ms = _get_boot_session_ms()
        if boot_ms is None:
            self.skipTest("GetTickCount64 boot session timestamp unavailable on non-Windows.")

        prof_path = self.sd / "policy_profile.json"
        prof_path.write_text(
            json.dumps(
                {
                    "mode": "unrestricted",
                    "allowL2WithoutApproval": True,
                    "allowL3Targets": True,
                    "allowUnrestrictedTier0": True,
                    "bootSessionMs": boot_ms - 600_000,  # 10 minutes earlier -> simulated reboot
                    "revertOnReboot": True,
                }
            ),
            encoding="utf-8",
        )
        loaded = load_policy_profile(self.sd)
        self.assertEqual(loaded["mode"], "strict")
        self.assertEqual(loaded["autoRevertedReason"], "SYSTEM_REBOOTED")


class TestV21ControlCenterServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.sd = Path(self._tmp.name)
        self.httpd, self.meta = create_control_center_server(self.sd, port=0)
        self.url = self.meta["url"]
        self.csrf = self.meta["csrfToken"]
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=2)
        self._tmp.cleanup()

    def test_html_health_state_and_csrf_guards(self) -> None:
        # 1. GET / serves single-page dark UI with embedded CSRF
        code, body = _http_request(f"{self.url}/")
        self.assertEqual(code, 200)
        html = body.decode("utf-8")
        self.assertIn("Local-First Computer Use", html)
        self.assertIn("CHẾ ĐỘ TURBO ĐANG BẬT", html)
        self.assertIn(self.csrf, html)

        # 2. GET /api/health
        code, body = _http_request(f"{self.url}/api/health")
        self.assertEqual(code, 200)
        health = json.loads(body.decode("utf-8"))
        self.assertTrue(health["ok"])
        self.assertEqual(health["version"], "2.1.0")

        # 3. Seed metric + WORM audit record and inspect /api/state unified feed
        record_token_event(
            self.sd,
            source="mcp",
            tool="cu_state",
            args_obj={"scope": "content"},
            response_text='{"ok": true, "elements": [{"id": "e1"}]}',
            ok=True,
            status="OK",
            elapsed_ms=42.5,
            result_obj={"ok": True, "elements": [{"id": "e1"}]},
        )
        WormAuditLog(self.sd).append("L2", "policy", "chrome", "click", "DENIED", {"reason": "strict"})

        code, body = _http_request(f"{self.url}/api/state")
        self.assertEqual(code, 200)
        state = json.loads(body.decode("utf-8"))
        self.assertTrue(state["ok"])
        self.assertEqual(state["policyProfile"]["mode"], "strict")
        self.assertFalse(state["killSwitchActive"])
        self.assertEqual(state["metrics"]["totalCalls"], 1)
        kinds = {item["kind"] for item in state["unifiedLog"]}
        self.assertIn("tool", kinds)
        self.assertIn("policy", kinds)

        # 4. POST /api/mode rejected without CSRF or with bad Origin
        code_no_csrf, _ = _http_request(
            f"{self.url}/api/mode",
            method="POST",
            payload={"mode": "turbo"},
        )
        self.assertEqual(code_no_csrf, 403)

        code_bad_origin, _ = _http_request(
            f"{self.url}/api/mode",
            method="POST",
            headers={"X-CU-CSRF": self.csrf, "Origin": "https://evil.example"},
            payload={"mode": "turbo"},
        )
        self.assertEqual(code_bad_origin, 403)

        # 5. Valid POST /api/mode -> turbo -> unrestricted (30m) -> strict
        code_turbo, body_turbo = _http_request(
            f"{self.url}/api/mode",
            method="POST",
            headers={"X-CU-CSRF": self.csrf, "Origin": self.url},
            payload={"mode": "turbo"},
        )
        self.assertEqual(code_turbo, 200)
        res_turbo = json.loads(body_turbo.decode("utf-8"))
        self.assertEqual(res_turbo["policyProfile"]["mode"], "turbo")
        self.assertTrue(res_turbo["policyProfile"]["allowL2WithoutApproval"])
        self.assertFalse(res_turbo["policyProfile"]["allowL3Targets"])

        code_unr, body_unr = _http_request(
            f"{self.url}/api/mode",
            method="POST",
            headers={"X-CU-CSRF": self.csrf, "Origin": self.url},
            payload={"mode": "unrestricted", "autoRevertMinutes": 30, "revertOnReboot": True},
        )
        self.assertEqual(code_unr, 200)
        res_unr = json.loads(body_unr.decode("utf-8"))
        self.assertEqual(res_unr["policyProfile"]["mode"], "unrestricted")
        self.assertIsNotNone(res_unr["policyProfile"]["expiresAtUtc"])

        # 6. POST /api/kill & POST /api/resume
        code_kill, _ = _http_request(
            f"{self.url}/api/kill",
            method="POST",
            headers={"X-CU-CSRF": self.csrf, "Origin": self.url},
            payload={},
        )
        self.assertEqual(code_kill, 200)
        self.assertTrue((self.sd / "KILL_SWITCH").exists())

        code_resume, _ = _http_request(
            f"{self.url}/api/resume",
            method="POST",
            headers={"X-CU-CSRF": self.csrf, "Origin": self.url},
            payload={},
        )
        self.assertEqual(code_resume, 200)
        self.assertFalse((self.sd / "KILL_SWITCH").exists())

        # 7. POST /api/metrics/reset
        code_reset, body_reset = _http_request(
            f"{self.url}/api/metrics/reset",
            method="POST",
            headers={"X-CU-CSRF": self.csrf, "Origin": self.url},
            payload={},
        )
        self.assertEqual(code_reset, 200)
        self.assertTrue(json.loads(body_reset.decode("utf-8"))["ok"])


class TestV21TrayAndSchema(unittest.TestCase):
    def test_cutray_self_check(self) -> None:
        tray_exe = lifecycle.get_tray_path(ROOT)
        self.assertTrue(tray_exe.exists(), f"Missing built CuTray.exe at {tray_exe}")
        proc = subprocess.run(
            [str(tray_exe), "--self-check"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, f"CuTray --self-check failed: stderr={proc.stderr}")
        payload = json.loads(proc.stdout.strip())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["component"], "CuTray")
        self.assertTrue(payload["winForms"])

    def test_tray_auto_disabled_inside_unittest(self) -> None:
        self.assertTrue(lifecycle.is_tray_disabled())

    def test_cu_control_schema_includes_turbo_and_auto_revert(self) -> None:
        reg = McpRegistry()
        register_core_tools(reg)
        tools = {t["name"]: t for t in reg.list_tools()}
        self.assertIn("cu_control", tools)
        props = tools["cu_control"]["inputSchema"]["properties"]
        self.assertEqual(props["mode"]["enum"], ["strict", "turbo", "unrestricted"])
        self.assertIn("auto_revert_minutes", props)
        self.assertIn("revert_on_reboot", props)


if __name__ == "__main__":
    unittest.main()
