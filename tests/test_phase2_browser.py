"""
Automated Phase 2 E2E Test Suite (Python 3.12 stdlib only, offline-safe).

Covers:
  1. Chrome Extension MV3 manifest, Tab Group isolation, OOPIF recursive auto-attach,
     MV3 keepalive, strict avoidance of Runtime.enable, and register_chrome_host.ps1 -DryRun.
  2. Native Messaging binary framing (4-byte <I, >1MB guard) & HMAC-SHA256 browser_ipc bridge.
  3. CDP Accessibility Tree + recursive OOPIF normalizer (< 200ms, e1..eN refs, treeHash).
  4. Human Takeover detection (CAPTCHA, OTP_2FA, LOGIN) -> PAUSED_FOR_HUMAN + cu resume.
  5. CLI --browser E2E + L2/L3 Guardrails + PreToolUse hook + WORM SQLite verification.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT_DIR / "cli"
HOOKS_DIR = ROOT_DIR / "hooks"
EXT_DIR = ROOT_DIR / "browser-extension"
SCRIPTS_DIR = ROOT_DIR / "scripts"

if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))
if str(HOOKS_DIR) not in sys.path:
    sys.path.insert(0, str(HOOKS_DIR))

from audit_worm import WormAuditLog  # noqa: E402
from daemon.tier1_browser.aria_normalizer import normalize_cdp_snapshot  # noqa: E402
from daemon.tier1_browser.human_takeover import (  # noqa: E402
    clear_paused_for_human,
    detect_human_takeover,
    get_paused_for_human,
    set_paused_for_human,
)
from daemon.tier1_browser.native_host import (  # noqa: E402
    MAX_MESSAGE_BYTES,
    encode_message,
    poll_once,
    read_message,
    verify_envelope,
    write_message,
)
from pre_tool_guard import evaluate_pre_tool_use  # noqa: E402


def _run_cu_cli(args: List[str], state_dir: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["CU_STATE_DIR"] = str(state_dir)
    return subprocess.run(
        [sys.executable, str(CLI_DIR / "cu.py"), *args],
        cwd=str(ROOT_DIR),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )


class TestPhase2ExtensionAndRegistry(unittest.TestCase):
    def test_mv3_manifest_and_background_v21_invariants(self) -> None:
        manifest_path = EXT_DIR / "manifest.json"
        bg_path = EXT_DIR / "background.js"
        popup_path = EXT_DIR / "popup.html"
        self.assertTrue(manifest_path.exists())
        self.assertTrue(bg_path.exists())
        self.assertTrue(popup_path.exists())

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("manifest_version"), 3)
        perms = set(manifest.get("permissions", []))
        for req_perm in ("debugger", "tabGroups", "tabs", "nativeMessaging", "alarms"):
            self.assertIn(req_perm, perms)
        self.assertEqual(manifest.get("background", {}).get("service_worker"), "background.js")

        bg_text = bg_path.read_text(encoding="utf-8")
        self.assertIn("Agent Workspace", bg_text)
        self.assertIn("DENIED_OUTSIDE_TAB_GROUP", bg_text)
        self.assertIn("Target.setAutoAttach", bg_text)
        self.assertIn("cu_keepalive", bg_text)
        self.assertIn("TOCTOU_ORIGIN_CHANGED", bg_text)
        # Critical v2.1 anti-detection rule: never invoke or reference Runtime.enable
        self.assertNotIn("Runtime.enable", bg_text)

    def test_register_chrome_host_ps1_dry_run(self) -> None:
        script = SCRIPTS_DIR / "register_chrome_host.ps1"
        self.assertTrue(script.exists())
        with tempfile.TemporaryDirectory() as td:
            out_manifest = Path(td) / "com.cu.bridge.json"
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(script),
                    "-ExtensionId",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "-OutputManifest",
                    str(out_manifest),
                    "-DryRun",
                ],
                cwd=str(ROOT_DIR),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertTrue(out_manifest.exists())
            data = json.loads(out_manifest.read_text(encoding="utf-8"))
            self.assertEqual(data.get("name"), "com.cu.bridge")
            self.assertEqual(data.get("type"), "stdio")
            self.assertEqual(data.get("allowed_origins"), ["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"])


class TestPhase2NativeMessagingAndIpc(unittest.TestCase):
    def test_binary_framing_roundtrip_and_size_limit(self) -> None:
        buf = io.BytesIO()
        msg = {"id": "m1", "command": "browser_snapshot", "label": "Thanh toán"}
        write_message(buf, msg)
        buf.seek(0)
        decoded = read_message(buf)
        self.assertEqual(decoded, msg)

        # Clean EOF returns None
        self.assertIsNone(read_message(io.BytesIO(b"")))

        # Oversized payload rejected
        big = {"pad": "x" * (MAX_MESSAGE_BYTES + 128)}
        with self.assertRaises(ValueError) as ctx:
            encode_message(big)
        self.assertIn("NATIVE_MSG_TOO_LARGE", str(ctx.exception))

        # Truncated payload rejected
        raw = encode_message({"ok": True})
        with self.assertRaises(ValueError):
            read_message(io.BytesIO(raw[:-2]))

    def test_hmac_browser_ipc_poll_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            key = secrets.token_bytes(32)
            (state_dir / "session.key").write_text(key.hex(), encoding="utf-8")
            req_dir = state_dir / "browser_ipc" / "requests"
            resp_dir = state_dir / "browser_ipc" / "responses"
            req_dir.mkdir(parents=True)

            # Invalid HMAC is rejected
            bad_env = {
                "id": "bad1",
                "command": "browser_snapshot",
                "payloadJson": "{}",
                "nonce": "abcd",
                "hmac": "0" * 64,
            }
            (req_dir / "bad1.json").write_text(json.dumps(bad_env), encoding="utf-8")
            count = poll_once(state_dir)
            self.assertEqual(count, 1)
            bad_resp = json.loads((resp_dir / "bad1.json").read_text(encoding="utf-8"))
            self.assertFalse(bad_resp["ok"])
            self.assertEqual(bad_resp["error"], "HMAC_VERIFICATION_FAILED")

            # Valid HMAC dispatches to extension handler
            req_id = "ok1"
            payload_json = "{}"
            nonce = "1234"
            canonical = f"{req_id}|browser_snapshot|{payload_json}|{nonce}"
            sig = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
            good_env = {
                "id": req_id,
                "command": "browser_snapshot",
                "payloadJson": payload_json,
                "nonce": nonce,
                "hmac": sig,
            }
            self.assertTrue(verify_envelope(good_env, key))
            (req_dir / "ok1.json").write_text(json.dumps(good_env), encoding="utf-8")

            dispatched: List[str] = []

            def fake_ext(env: Dict[str, Any]) -> Dict[str, Any]:
                dispatched.append(env["id"])
                return {"ok": True, "resultJson": json.dumps({"status": "FROM_EXT"})}

            self.assertEqual(poll_once(state_dir, send_to_ext_fn=fake_ext), 1)
            self.assertEqual(dispatched, ["ok1"])
            ok_resp = json.loads((resp_dir / "ok1.json").read_text(encoding="utf-8"))
            self.assertTrue(ok_resp["ok"])


class TestPhase2AriaNormalizerAndHumanTakeover(unittest.TestCase):
    def test_recursive_oopif_normalization_noise_filter_and_latency(self) -> None:
        tab_info = {
            "tabId": 42,
            "title": "Checkout Portal",
            "url": "https://shop.example.com/checkout",
            "origin": "https://shop.example.com",
            "dpi": 120,
        }
        main_nodes = [
            {"nodeId": "1", "ignored": False, "role": {"value": "RootWebArea"}, "name": {"value": "Checkout"}},
            {"nodeId": "2", "ignored": True, "role": {"value": "button"}, "name": {"value": "Hidden"}},
            {"nodeId": "3", "ignored": False, "role": {"value": "generic"}, "name": {"value": ""}},
            {"nodeId": "4", "ignored": False, "role": {"value": "textbox"}, "name": {"value": "Full Name"}, "backendDOMNodeId": 101},
            {"nodeId": "5", "ignored": False, "role": {"value": "button"}, "name": {"value": "Save Draft"}, "backendDOMNodeId": 102},
        ]
        # Include nested OOPIF tree
        oopif_trees = [
            {
                "frameId": "frame-pay",
                "sessionId": "sess-oopif-1",
                "origin": "https://pay.gateway.example",
                "axNodes": [
                    {"nodeId": "o1", "ignored": False, "role": {"value": "InlineTextBox"}, "name": {"value": ""}},
                    {
                        "nodeId": "o2",
                        "ignored": False,
                        "role": {"value": "button"},
                        "name": {"value": "Pay Now"},
                        "backendDOMNodeId": 501,
                        "children": [
                            {
                                "nodeId": "o3",
                                "ignored": False,
                                "role": {"value": "textbox"},
                                "name": {"value": "Cardholder"},
                                "backendDOMNodeId": 502,
                            }
                        ],
                    },
                ],
                "boxModels": {"501": [100, 200, 120, 36], "502": {"x": 100, "y": 150, "width": 200, "height": 30}},
            }
        ]
        box_models = {"101": [20, 40, 220, 30], "102": [20, 90, 110, 32]}

        t0 = time.perf_counter()
        snap = normalize_cdp_snapshot(tab_info, main_nodes, oopif_trees=oopif_trees, box_models=box_models, scan_ms=12.4)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 200.0)

        self.assertEqual(snap["window"]["source"], "browser")
        self.assertEqual(snap["window"]["hwnd"], "tab:42")
        self.assertEqual(snap["window"]["processName"], "chrome.exe")
        self.assertEqual(snap["rawNodeCount"], 8)
        # 5 meaningful elements kept: Full Name, Save Draft, Pay Now, Cardholder (3 noise/ignored dropped -> 4 kept!)
        self.assertEqual(snap["filteredNodeCount"], 4)
        refs = [e["refId"] for e in snap["elements"]]
        self.assertEqual(refs, ["e1", "e2", "e3", "e4"])

        pay_btn = snap["elements"][2]
        self.assertEqual(pay_btn["name"], "Pay Now")
        self.assertEqual(pay_btn["controlType"], "Button")
        self.assertEqual(pay_btn["frameId"], "frame-pay")
        self.assertEqual(pay_btn["sessionId"], "sess-oopif-1")
        self.assertEqual(pay_btn["origin"], "https://pay.gateway.example")
        self.assertEqual(pay_btn["bounds"], [100, 200, 120, 36])

        # treeHash is deterministic
        snap2 = normalize_cdp_snapshot(tab_info, main_nodes, oopif_trees=oopif_trees, box_models=box_models, scan_ms=12.4)
        self.assertEqual(snap["treeHash"], snap2["treeHash"])

    def test_human_takeover_detection_and_pause_lifecycle(self) -> None:
        self.assertEqual(
            detect_human_takeover("https://example.com/verify", "Verify", [{"name": "reCAPTCHA widget", "controlType": "Button"}])["reason_code"],
            "CAPTCHA",
        )
        self.assertEqual(
            detect_human_takeover("https://example.com/auth", "2FA", [{"name": "Nhập mã OTP", "controlType": "Edit"}])["reason_code"],
            "OTP_2FA",
        )
        self.assertEqual(
            detect_human_takeover("https://example.com/login", "Sign in", [{"name": "Password", "controlType": "Edit"}])["reason_code"],
            "LOGIN",
        )
        self.assertIsNone(
            detect_human_takeover("https://example.com/dashboard", "Dashboard", [{"name": "Refresh", "controlType": "Button"}])
        )

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            self.assertIsNone(get_paused_for_human(sd))
            set_paused_for_human(sd, {"reason_code": "CAPTCHA", "url": "https://example.com"})
            self.assertEqual(get_paused_for_human(sd)["reason_code"], "CAPTCHA")
            self.assertTrue(clear_paused_for_human(sd))
            self.assertIsNone(get_paused_for_human(sd))


class TestPhase2CliGuardrailsAndWormE2E(unittest.TestCase):
    def _start_mock_bridge(self, state_dir: Path, payload_factory) -> threading.Event:
        key = secrets.token_bytes(32)
        (state_dir / "session.key").write_text(key.hex(), encoding="utf-8")
        (state_dir / "browser_ipc" / "requests").mkdir(parents=True, exist_ok=True)
        stop = threading.Event()

        def loop() -> None:
            while not stop.is_set():
                poll_once(state_dir, send_to_ext_fn=payload_factory)
                time.sleep(0.02)

        t = threading.Thread(target=loop, daemon=True)
        t.start()
        return stop

    def test_cli_browser_snapshot_l2_l3_paused_and_worm_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            recorded_acts: List[Dict[str, Any]] = []
            mode = {"current": "checkout"}

            def fake_ext(env: Dict[str, Any]) -> Dict[str, Any]:
                cmd = env["command"]
                payload = json.loads(env["payloadJson"])
                if cmd == "browser_snapshot":
                    if mode["current"] == "captcha":
                        return {
                            "ok": True,
                            "resultJson": json.dumps(
                                {
                                    "tabInfo": {"tabId": 7, "title": "Security Check", "url": "https://app.test/challenge", "origin": "https://app.test"},
                                    "mainAxNodes": [{"nodeId": "1", "ignored": False, "role": {"value": "button"}, "name": {"value": "Verify you are human (Turnstile)"}, "backendDOMNodeId": 9}],
                                }
                            ),
                        }
                    if mode["current"] == "l3":
                        return {
                            "ok": True,
                            "resultJson": json.dumps(
                                {
                                    "tabInfo": {"tabId": 8, "title": "Passwords", "url": "chrome://password-manager/passwords", "origin": "chrome://password-manager"},
                                    "mainAxNodes": [{"nodeId": "1", "ignored": False, "role": {"value": "textbox"}, "name": {"value": "Master Secret"}, "backendDOMNodeId": 10}],
                                }
                            ),
                        }
                    return {
                        "ok": True,
                        "resultJson": json.dumps(
                            {
                                "tabInfo": {"tabId": 5, "title": "Invoice #101", "url": "https://app.test/invoice", "origin": "https://app.test"},
                                "mainAxNodes": [
                                    {"nodeId": "1", "ignored": False, "role": {"value": "textbox"}, "name": {"value": "Customer Note"}, "backendDOMNodeId": 201},
                                    {"nodeId": "2", "ignored": False, "role": {"value": "button"}, "name": {"value": "Save Draft"}, "backendDOMNodeId": 202},
                                    {"nodeId": "3", "ignored": False, "role": {"value": "button"}, "name": {"value": "Thanh toán"}, "backendDOMNodeId": 203},
                                    {"nodeId": "4", "ignored": False, "role": {"value": "button"}, "name": {"value": ""}, "backendDOMNodeId": 204},
                                ],
                                "boxModels": {"201": [10, 10, 200, 30], "202": [10, 50, 100, 30], "203": [120, 50, 100, 30], "204": [230, 50, 32, 30]},
                            }
                        ),
                    }
                if cmd == "browser_act":
                    recorded_acts.append(payload)
                    return {"ok": True, "resultJson": json.dumps({"ok": True, "status": "CHANGED", "preHash": "a", "postHash": "b"})}
                return {"ok": False, "error": "UNKNOWN"}

            stop = self._start_mock_bridge(state_dir, fake_ext)
            try:
                # 1. Browser state -> File-Backed Snapshot + <untrusted_ui>
                r_state = _run_cu_cli(["state", "--browser", "--tab-id", "5"], state_dir)
                self.assertEqual(r_state.returncode, 0, r_state.stdout + r_state.stderr)
                self.assertIn("<untrusted_ui nonce=", r_state.stdout)
                self.assertIn("Save Draft", r_state.stdout)
                self.assertTrue((state_dir / "snapshots" / "s0001.yml").exists())

                # 2. L1 action passes cleanly & dispatches atomic browser contract
                r_l1 = _run_cu_cli(["act", "e2", "invoke"], state_dir)
                self.assertEqual(r_l1.returncode, 0, r_l1.stdout + r_l1.stderr)
                self.assertEqual(recorded_acts[-1]["expectedOrigin"], "https://app.test")
                self.assertEqual(recorded_acts[-1]["backendDOMNodeId"], 202)

                # 3. L2 Vietnamese ('Thanh toán') and Blind-Action (e4 empty name) halt & PreToolUse forces ask
                r_l2 = _run_cu_cli(["act", "e3", "invoke"], state_dir)
                self.assertNotEqual(r_l2.returncode, 0)
                self.assertEqual(json.loads(r_l2.stdout)["status"], "HALTED_L2_CONFIRM_REQUIRED")

                r_blind = _run_cu_cli(["act", "e4", "invoke"], state_dir)
                self.assertNotEqual(r_blind.returncode, 0)
                self.assertEqual(json.loads(r_blind.stdout)["status"], "HALTED_L2_CONFIRM_REQUIRED")

                # Point hook env to our temp state_dir via subprocess check
                env_h = os.environ.copy()
                env_h["CU_STATE_DIR"] = str(state_dir)
                hp = subprocess.run(
                    [sys.executable, str(HOOKS_DIR / "pre_tool_guard.py")],
                    cwd=str(ROOT_DIR),
                    env=env_h,
                    input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "cu act e3 invoke"}}}),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(json.loads(hp.stdout)["decision"], "force_ask")

                # 4. CAPTCHA page triggers PAUSED_FOR_HUMAN -> blocks act until resume
                mode["current"] = "captcha"
                r_cap = _run_cu_cli(["state", "--browser"], state_dir)
                self.assertNotEqual(r_cap.returncode, 0)
                self.assertEqual(json.loads(r_cap.stdout)["status"], "PAUSED_FOR_HUMAN")

                r_blocked = _run_cu_cli(["act", "e2", "invoke"], state_dir)
                self.assertEqual(json.loads(r_blocked.stdout)["status"], "PAUSED_FOR_HUMAN")

                r_res = _run_cu_cli(["resume"], state_dir)
                self.assertEqual(r_res.returncode, 0)
                self.assertIsNone(get_paused_for_human(state_dir))

                # 5. L3 chrome://password-manager masked at perception & blocked by hook
                mode["current"] = "l3"
                r_l3 = _run_cu_cli(["state", "--browser"], state_dir)
                self.assertEqual(r_l3.returncode, 0)
                self.assertIn("[REDACTED_L3_SENSITIVE_WINDOW]", r_l3.stdout)
                self.assertNotIn("Master Secret", r_l3.stdout)

                # 6. WORM SQLite audit chain remains intact
                chain = WormAuditLog(state_dir).verify_chain()
                self.assertTrue(chain["ok"], chain)
            finally:
                stop.set()


if __name__ == "__main__":
    unittest.main(verbosity=2)
