"""Tests for v1.4.0 Token Telemetry & Offline Interactive HTML Dashboard."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT_DIR / "cli"
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from package_plugin import FORBIDDEN_FILENAMES, build_plugin_package, validate_plugin_package
from token_telemetry import (
    FULLSCREEN_BASELINE_IMAGE_TOKENS,
    estimate_image_tokens,
    estimate_text_tokens,
    record_token_event,
    render_dashboard_html,
    reset_metrics,
    summarize_metrics,
)


def _rpc_send(proc: subprocess.Popen, payload: dict) -> None:
    assert proc.stdin is not None
    proc.stdin.write((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
    proc.stdin.flush()


def _rpc_recv(proc: subprocess.Popen) -> dict:
    assert proc.stdout is not None
    raw = proc.stdout.readline()
    if not raw:
        raise AssertionError("MCP server closed stdout unexpectedly")
    return json.loads(raw.decode("utf-8"))


class TestTokenTelemetry(unittest.TestCase):
    def test_text_and_image_token_estimators(self) -> None:
        self.assertEqual(estimate_text_tokens(""), 0)
        self.assertEqual(estimate_text_tokens("abcd" * 10), 10)
        self.assertGreater(estimate_text_tokens("Xin chào Việt Nam"), estimate_text_tokens("Xin chao Viet Nam"))
        self.assertEqual(estimate_image_tokens(1920, 1080), FULLSCREEN_BASELINE_IMAGE_TOKENS)
        self.assertLess(estimate_image_tokens(256, 256), FULLSCREEN_BASELINE_IMAGE_TOKENS)
        self.assertEqual(estimate_image_tokens(0, 100), 0)

    def test_record_summarize_dashboard_and_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            ev1 = record_token_event(sd, "mcp", "cu_state", {"include_shell": True}, "<untrusted_ui>Taskbar</untrusted_ui>", True, "OK", 15.2)
            ev2 = record_token_event(sd, "mcp", "cu_mouse", {"action": "right_click", "x": 1500, "y": 1056}, '{"ok":true}', True, "OK", 11.8)
            ev3 = record_token_event(sd, "mcp", "cu_skill", {"action": "run", "skill_id": "demo"}, '{"ok":true}', True, "OK", 42.0, result_obj={"ok": True, "stepCount": 3})
            self.assertIsNotNone(ev1)
            self.assertIsNotNone(ev2)
            self.assertIsNotNone(ev3)
            self.assertGreater(ev1["savedTokensEst"], 500)
            self.assertGreater(ev3["savedTokensEst"], 4000)

            summary = summarize_metrics(sd, limit=50)
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["totalCalls"], 3)
            self.assertGreater(summary["totalTokens"], 0)
            self.assertGreater(summary["totalSavedTokensEst"], 4500)
            self.assertGreater(summary["savingsPct"], 80.0)
            self.assertIn("cu_state", summary["byTool"])
            self.assertIn("cu_mouse", summary["byTool"])
            self.assertIn("cu_skill", summary["byTool"])

            dash = render_dashboard_html(sd)
            self.assertTrue(dash["ok"])
            dash_path = Path(dash["dashboardPath"])
            self.assertTrue(dash_path.exists())
            html_txt = dash_path.read_text(encoding="utf-8")
            self.assertIn("<svg", html_txt)
            self.assertIn("cu_state", html_txt)
            self.assertNotIn("https://", html_txt)
            self.assertNotIn("http://", html_txt)

            reset_res = reset_metrics(sd)
            self.assertTrue(reset_res["ok"])
            self.assertEqual(summarize_metrics(sd)["totalCalls"], 0)

    def test_mcp_cu_metrics_auto_recording_dashboard_and_l2_reset(self) -> None:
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
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
                _rpc_recv(proc)

                # Calling cu_status records 1 token telemetry event automatically
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "cu_status", "arguments": {"auto_start": False}}})
                r2 = _rpc_recv(proc)
                st = json.loads(r2["result"]["content"][0]["text"])
                self.assertIn("tokenSummary", st)

                # cu_metrics summary reflects the recorded call
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "cu_metrics", "arguments": {"action": "summary"}}})
                r3 = _rpc_recv(proc)
                m = json.loads(r3["result"]["content"][0]["text"])
                self.assertTrue(m["ok"])
                self.assertEqual(m["totalCalls"], 1)
                self.assertIn("cu_status", m["byTool"])

                # cu_metrics dashboard generates offline HTML
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "cu_metrics", "arguments": {"action": "dashboard"}}})
                r4 = _rpc_recv(proc)
                d = json.loads(r4["result"]["content"][0]["text"])
                self.assertTrue(d["ok"])
                self.assertTrue(Path(d["dashboardPath"]).exists())

                # Unapproved reset is gated at L2
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "cu_metrics", "arguments": {"action": "reset", "approved": False}}})
                r5 = _rpc_recv(proc)
                self.assertTrue(r5["result"]["isError"])
                self.assertEqual(json.loads(r5["result"]["content"][0]["text"])["status"], "HALTED_L2_CONFIRM_REQUIRED")

                # Approved reset clears telemetry
                _rpc_send(proc, {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "cu_metrics", "arguments": {"action": "reset", "approved": True}}})
                r6 = _rpc_recv(proc)
                self.assertFalse(r6["result"]["isError"])
                self.assertEqual(json.loads(r6["result"]["content"][0]["text"])["status"], "METRICS_RESET")
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream:
                        try:
                            stream.close()
                        except Exception:
                            pass
                proc.wait(timeout=5)
                self.assertEqual(proc.returncode, 0)

    def test_cli_metrics_and_packager_forbids_runtime_telemetry_files(self) -> None:
        self.assertIn("token_metrics.jsonl", FORBIDDEN_FILENAMES)
        self.assertIn("token_dashboard.html", FORBIDDEN_FILENAMES)
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            record_token_event(sd, "cli", "cu_state", {}, "hello", True, "OK", 10.0)
            env = dict(os.environ)
            env["CU_STATE_DIR"] = str(sd)
            proc = subprocess.run(
                [sys.executable, str(CLI_DIR / "cu.py"), "metrics", "--dashboard"],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertTrue(out["ok"])
            self.assertTrue(Path(out["dashboardPath"]).exists())

            pkg_res = build_plugin_package(Path(td) / "dist", source_root=ROOT_DIR)
            self.assertTrue(pkg_res["ok"], pkg_res)
            val = validate_plugin_package(Path(pkg_res["zipPath"]))
            self.assertTrue(val["ok"], val)


if __name__ == "__main__":
    unittest.main()
