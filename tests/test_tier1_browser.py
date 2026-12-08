"""
Unit tests for daemon.tier1_browser modules.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
DAEMON_DIR = ROOT_DIR / "daemon"
if str(DAEMON_DIR) not in sys.path:
    sys.path.insert(0, str(DAEMON_DIR))

from tier1_browser import native_host, aria_normalizer, human_takeover


class TestTier1BrowserModules(unittest.TestCase):
    def test_native_host_framing(self) -> None:
        msg = {"command": "ping", "data": 123}
        encoded = native_host.encode_message(msg)
        self.assertTrue(len(encoded) > 4)
        
        bio = io.BytesIO(encoded)
        decoded = native_host.read_message(bio)
        self.assertEqual(decoded, msg)

        # Oversized test
        with self.assertRaises(ValueError) as ctx:
            native_host.encode_message({"huge": "A" * (native_host.MAX_MESSAGE_BYTES + 1)})
        self.assertEqual(str(ctx.exception), "NATIVE_MSG_TOO_LARGE")

    def test_aria_normalizer(self) -> None:
        tab_info = {"tabId": 42, "title": "Test Page", "url": "https://example.com", "dpi": 96}
        main_ax_nodes = [
            {"nodeId": "1", "ignored": True, "role": {"value": "generic"}, "name": {"value": ""}},
            {"nodeId": "2", "ignored": False, "role": {"value": "button"}, "name": {"value": "Submit"}},
            {"nodeId": "3", "ignored": False, "role": {"value": "textbox"}, "name": {"value": "Username"}, "value": {"value": "admin"}},
            {"nodeId": "4", "ignored": False, "role": {"value": "StaticText"}, "name": {"value": ""}},  # should be filtered out
        ]
        box_models = {"2": [10, 20, 100, 30]}

        snapshot = aria_normalizer.normalize_cdp_snapshot(
            tab_info=tab_info,
            main_ax_nodes=main_ax_nodes,
            box_models=box_models,
            scan_ms=12.5,
        )

        self.assertEqual(snapshot["window"]["hwnd"], "tab:42")
        self.assertEqual(snapshot["window"]["title"], "Test Page")
        self.assertEqual(snapshot["rawNodeCount"], 4)
        self.assertEqual(snapshot["filteredNodeCount"], 2)
        self.assertEqual(snapshot["scanMs"], 12.5)
        self.assertTrue(isinstance(snapshot["treeHash"], str))
        self.assertEqual(len(snapshot["treeHash"]), 16)

        els = snapshot["elements"]
        self.assertEqual(len(els), 2)
        self.assertEqual(els[0]["refId"], "e1")
        self.assertEqual(els[0]["controlType"], "Button")
        self.assertEqual(els[0]["name"], "Submit")
        self.assertEqual(els[0]["bounds"], [10, 20, 100, 30])

        self.assertEqual(els[1]["refId"], "e2")
        self.assertEqual(els[1]["controlType"], "Edit")
        self.assertEqual(els[1]["name"], "Username")
        self.assertEqual(els[1]["value"], "admin")

    def test_human_takeover_detection_and_pause_state(self) -> None:
        # Safe
        res = human_takeover.detect_human_takeover("https://example.com/app", "Dashboard", [{"controlType": "Button", "name": "Click"}])
        self.assertIsNone(res)

        # CAPTCHA
        res_cap = human_takeover.detect_human_takeover("https://example.com/login", "Security Check", [{"controlType": "Text", "name": "Please solve reCAPTCHA"}])
        self.assertIsNotNone(res_cap)
        self.assertEqual(res_cap["reason_code"], "CAPTCHA")

        # Login / Password
        res_login = human_takeover.detect_human_takeover("https://example.com/login", "Login", [{"controlType": "Edit", "name": "password", "role": "textbox"}])
        self.assertIsNotNone(res_login)
        self.assertEqual(res_login["reason_code"], "LOGIN")

        # Pause state manager
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            self.assertIsNone(human_takeover.get_paused_for_human(state_dir))
            
            pause_info = {"reason_code": "CAPTCHA", "url": "https://example.com"}
            human_takeover.set_paused_for_human(state_dir, pause_info)
            
            retrieved = human_takeover.get_paused_for_human(state_dir)
            self.assertEqual(retrieved, pause_info)

            cleared = human_takeover.clear_paused_for_human(state_dir)
            self.assertTrue(cleared)
            self.assertIsNone(human_takeover.get_paused_for_human(state_dir))


if __name__ == "__main__":
    unittest.main()
