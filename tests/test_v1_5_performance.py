import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))
sys.path.insert(0, str(ROOT / "mcp"))
sys.path.insert(0, str(ROOT))

import cu  # noqa: E402
import server as mcp_server  # noqa: E402
from daemon.tier1_browser import native_host  # noqa: E402


class TestV15Performance(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "cu_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "snapshots").mkdir(parents=True, exist_ok=True)
        self.old_env = os.environ.get("CU_STATE_DIR")
        os.environ["CU_STATE_DIR"] = str(self.state_dir)

    def tearDown(self) -> None:
        if self.old_env is None:
            os.environ.pop("CU_STATE_DIR", None)
        else:
            os.environ["CU_STATE_DIR"] = self.old_env
        self._tmp.cleanup()

    def test_compact_snapshot_strips_scroll_item_renders_80_inline_and_filters(self) -> None:
        elements = []
        for i in range(1, 61):
            elements.append(
                {
                    "refId": f"e{i}",
                    "controlType": "Button" if i % 2 == 1 else "Text",
                    "name": f"Item {i}" if i != 42 else "Lịch học",
                    "automationId": f"id_{i}",
                    "bounds": {"x": 10, "y": i * 20, "w": 120, "h": 24},
                    "isEnabled": True,
                    "patterns": ["invoke", "scroll_item"] if i % 2 == 1 else ["scroll_item"],
                    "valuePreview": "",
                }
            )
        snap = {
            "window": {
                "hwnd": "0x00012345",
                "pid": 1000,
                "processName": "chrome.exe",
                "title": "HCMUE",
                "url": "https://online.hcmue.edu.vn/student",
                "dpi": 96,
            },
            "rawNodeCount": 300,
            "filteredNodeCount": 60,
            "scanMs": 45.2,
            "treeHash": "abc123",
            "elements": elements,
        }
        snap_file = self.state_dir / "snapshots" / "s0001.yml"
        rendered = cu.format_compact_snapshot(snap, snap_file)
        self.assertIn('url="https://online.hcmue.edu.vn/student"', rendered)
        self.assertNotIn("scroll_item", rendered)
        # All 60 elements fit inline without "... more elements" truncation
        self.assertIn("e60: Text", rendered)
        self.assertNotIn("more elements", rendered)

        filtered = cu.format_compact_snapshot(snap, snap_file, query="Lịch học")
        self.assertIn("e42: Text", filtered)
        self.assertNotIn("e1: Button", filtered)

        interactive = cu.format_compact_snapshot(snap, snap_file, interactive_only=True)
        self.assertIn("e1: Button", interactive)
        self.assertNotIn("e2: Text", interactive)

    def test_mcp_return_state_combines_act_and_observe_and_logs_telemetry(self) -> None:
        fake_snap_text = (
            '<untrusted_ui nonce="aaaa1111">\n'
            'window: hwnd=0x00112233 pid=42 process=chrome.exe title="Portal" dpi=96\n'
            'snapshot_file: C:/tmp/s0001.yml hash=h1 raw=10 kept=2 scan_ms=12.0\n'
            'elements:\n'
            '  - e1: Button "Đăng nhập" [invoke] (10,20,80,30)\n'
            '</untrusted_ui nonce="aaaa1111">'
        )
        fake_act_res = {"ok": True, "status": "CHANGED", "elapsedMs": 120.5}

        with (
            mock.patch.object(mcp_server, "_ensure_ready", return_value=(self.state_dir, None)),
            mock.patch.object(cu, "_execute_single_action", return_value=fake_act_res),
            mock.patch.object(cu, "capture_post_action_state", return_value=fake_snap_text) as mock_cap,
        ):
            rpc_resp = mcp_server.handle_rpc_request(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "cu_act",
                        "arguments": {"ref": "e1", "action": "invoke", "return_state": True},
                    },
                }
            )

        self.assertIsNotNone(rpc_resp)
        mock_cap.assert_called_once()
        res_text = rpc_resp["result"]["content"][0]["text"]
        self.assertTrue(res_text.startswith('{"ok": true, "status": "CHANGED"'))
        self.assertIn('<untrusted_ui nonce="aaaa1111">', res_text)

        metrics_file = self.state_dir / "token_metrics.jsonl"
        self.assertTrue(metrics_file.exists())
        rows = [json.loads(line) for line in metrics_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "CHANGED")
        self.assertGreater(rows[0]["outputTokens"], 30)

    def test_native_host_atomic_claim_prevents_replay_race(self) -> None:
        key = secrets.token_bytes(32)
        (self.state_dir / "session.key").write_text(key.hex(), encoding="utf-8")
        req_dir = self.state_dir / "browser_ipc" / "requests"
        req_dir.mkdir(parents=True, exist_ok=True)

        req_id = "req_atomic_1"
        nonce = secrets.token_hex(8)
        ts_ms = int(time.time() * 1000)
        payload_json = "{}"
        canonical = f"{req_id}|ping|{payload_json}|{nonce}|{ts_ms}"
        sig = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        env = {"id": req_id, "command": "ping", "payloadJson": payload_json, "nonce": nonce, "tsMs": ts_ms, "hmac": sig}
        (req_dir / f"{req_id}.json").write_text(json.dumps(env), encoding="utf-8")

        counts = []

        def worker():
            counts.append(native_host.poll_once(self.state_dir))

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        resp_file = self.state_dir / "browser_ipc" / "responses" / f"{req_id}.json"
        resp_data = json.loads(resp_file.read_text(encoding="utf-8")) if resp_file.exists() else None
        self.assertEqual(sum(counts), 1, msg=f"counts={counts} req_files={[p.name for p in req_dir.iterdir()]} resp={resp_data}")
        self.assertTrue(resp_data and resp_data.get("ok"), msg=f"counts={counts} resp={resp_data}")
        self.assertEqual(list(req_dir.glob("*.processing")), [])

    def test_native_host_drains_pings_and_exits_cleanly_on_eof(self) -> None:
        ping_bytes = native_host.encode_message({"type": "ping"})
        stdin_buf = io.BytesIO(ping_bytes)  # ping followed immediately by EOF
        stdout_buf = io.BytesIO()
        rc = native_host.run_native_stdio_host(self.state_dir, stdin_stream=stdin_buf, stdout_stream=stdout_buf)
        self.assertEqual(rc, 0)
        self.assertTrue((self.state_dir / "browser_ipc" / "host.pid").exists())


if __name__ == "__main__":
    unittest.main()
