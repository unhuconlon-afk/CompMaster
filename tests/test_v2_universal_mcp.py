import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "cli"))

from cu_mcp import __version__, lifecycle  # noqa: E402
from cu_mcp.backends import WindowsDesktopBackend  # noqa: E402
from cu_mcp.protocol import McpServer  # noqa: E402
from cu_mcp.setup_clients import install_clients, run_doctor, uninstall_clients  # noqa: E402
from cu_mcp.transports.http_local import create_local_http_server  # noqa: E402
from daemon.skill_compiler import SkillStore  # noqa: E402
from audit_worm import WormAuditLog  # noqa: E402


class TestV2UniversalMcp(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "cu_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "snapshots").mkdir(parents=True, exist_ok=True)
        self.old_env = os.environ.get("CU_STATE_DIR")
        os.environ["CU_STATE_DIR"] = str(self.state_dir)

        self.backend = WindowsDesktopBackend(
            root_dir=ROOT,
            ensure_ready_fn=lambda auto_start=False: (self.state_dir, None),
        )
        self.server = McpServer(backend=self.backend)

    def tearDown(self) -> None:
        if self.old_env is None:
            os.environ.pop("CU_STATE_DIR", None)
        else:
            os.environ["CU_STATE_DIR"] = self.old_env
        self._tmp.cleanup()

    def test_initialize_capabilities_instructions_and_tool_annotations(self) -> None:
        init_res = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "test"}},
            }
        )
        self.assertIsNotNone(init_res)
        r = init_res["result"]
        self.assertEqual(r["protocolVersion"], "2025-03-26")
        self.assertEqual(r["serverInfo"]["version"], __version__)
        self.assertIn("instructions", r)
        self.assertIn("cu_skill", r["instructions"])
        for cap in ("tools", "resources", "prompts", "logging"):
            self.assertIn(cap, r["capabilities"])

        tools_res = self.server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = tools_res["result"]["tools"]
        self.assertEqual(len(tools), 12)
        for t in tools:
            self.assertIn("annotations", t)
            self.assertIn("readOnlyHint", t["annotations"])
            self.assertIn("destructiveHint", t["annotations"])
            self.assertIn("title", t["annotations"])

    def test_resources_templates_and_prompts(self) -> None:
        # Prepare a sample snapshot, WORM audit entry, and skill
        (self.state_dir / "snapshots" / "s0001.yml").write_text("window:\n  hwnd: '0x1'\nelements: []\n", encoding="utf-8")
        WormAuditLog(self.state_dir).append("L0", "test", "app", "state", "OK", {})
        store = SkillStore(self.state_dir)
        store.save(
            {
                "skillId": "demo_skill",
                "name": "Demo Skill",
                "description": "Zero token demo",
                "steps": [],
                "params": [],
            }
        )

        res_list = self.server.handle_request({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})["result"]["resources"]
        uris = {x["uri"] for x in res_list}
        for expected in ("cu://status", "cu://windows", "cu://snapshot/latest", "cu://skills", "cu://metrics/summary", "cu://metrics/dashboard", "cu://audit/recent"):
            self.assertIn(expected, uris)

        tmpls = self.server.handle_request({"jsonrpc": "2.0", "id": 4, "method": "resources/templates/list"})["result"]["resourceTemplates"]
        self.assertTrue(any(t["uriTemplate"] == "cu://skills/{skill_id}" for t in tmpls))

        for uri in ("cu://status", "cu://snapshot/latest", "cu://skills", "cu://skills/demo_skill", "cu://metrics/summary", "cu://metrics/dashboard", "cu://audit/recent"):
            read_r = self.server.handle_request({"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": uri}})
            self.assertIn("contents", read_r["result"], msg=f"Failed uri={uri}")
            self.assertTrue(len(read_r["result"]["contents"][0]["text"]) > 0)

        prompts_list = self.server.handle_request({"jsonrpc": "2.0", "id": 6, "method": "prompts/list"})["result"]["prompts"]
        pnames = {p["name"] for p in prompts_list}
        self.assertEqual(pnames, {"desktop_automate", "browser_zero_screenshot", "compile_zero_token_skill", "pip_isolated_task"})

        got = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "prompts/get",
                "params": {"name": "desktop_automate", "arguments": {"goal": "Send report", "app": "Zalo"}},
            }
        )["result"]
        self.assertIn("Zalo", got["messages"][0]["content"]["text"])

    def test_multi_client_lease_prevents_premature_daemon_shutdown(self) -> None:
        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None
        lifecycle.register_client_lease(self.state_dir, client_name="client_a")
        other_pid = 999991  # pretend peer PID is alive while second client holds a lease
        lifecycle.register_client_lease(self.state_dir, client_name="client_b", pid=other_pid)

        with (
            mock.patch.object(lifecycle, "_OWNED_WATCHDOG_PROC", fake_proc),
            mock.patch.object(lifecycle, "_OWNED_STATE_DIR", self.state_dir),
            mock.patch.object(lifecycle, "_is_pid_alive", side_effect=lambda p: p in (os.getpid(), other_pid)),
        ):
            stopped = lifecycle.shutdown_if_owned(force=False, keep_daemon=False)
            self.assertFalse(stopped)
            fake_proc.terminate.assert_not_called()

            # Once peer lease disappears, last client exiting shuts down owned watchdog
            lifecycle.unregister_client_lease(self.state_dir, pid=other_pid)
            stopped_last = lifecycle.shutdown_if_owned(force=False, keep_daemon=False)
            self.assertTrue(stopped_last)
            fake_proc.terminate.assert_called_once()

    def test_local_http_transport_enforces_bearer_origin_and_serves_mcp(self) -> None:
        httpd, token = create_local_http_server(self.server, self.state_dir, host="127.0.0.1", port=0)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/mcp"
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")

            # 1. Missing bearer token -> 401
            req_unauth = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
            with self.assertRaises(urllib.error.HTTPError) as ctx1:
                urllib.request.urlopen(req_unauth, timeout=5)
            self.assertEqual(ctx1.exception.code, 401)

            # 2. Foreign Origin -> 403 (DNS rebinding guard)
            req_origin = urllib.request.Request(
                url,
                data=body,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                    "Origin": "https://evil.example",
                },
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(req_origin, timeout=5)
            self.assertEqual(ctx2.exception.code, 403)

            # 3. Valid bearer token + localhost origin -> 200 JSON-RPC
            req_ok = urllib.request.Request(
                url,
                data=body,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                    "Origin": "http://127.0.0.1",
                },
            )
            with urllib.request.urlopen(req_ok, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                parsed = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(parsed["id"], 1)
                self.assertEqual(parsed["result"], {})
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_setup_clients_install_preserves_existing_and_uninstalls_cleanly(self) -> None:
        cfg_root = Path(self._tmp.name) / "clients_cfg"
        cfg_root.mkdir()
        claude_cfg = cfg_root / "claude_desktop_config.json"
        vscode_cfg = cfg_root / "vscode_mcp.json"
        codex_cfg = cfg_root / "codex_config.toml"

        claude_cfg.write_text(json.dumps({"mcpServers": {"other-server": {"command": "node"}}}), encoding="utf-8")
        vscode_cfg.write_text(json.dumps({"servers": {"keep-me": {"type": "stdio", "command": "uvx"}}}), encoding="utf-8")
        codex_cfg.write_text('[mcp_servers.other]\ncommand = "echo"\n', encoding="utf-8")

        overrides = {"claude-desktop": claude_cfg, "vscode": vscode_cfg, "codex": codex_cfg}
        inst = install_clients(clients=["claude-desktop", "vscode", "codex"], unified_state=True, config_overrides=overrides)
        self.assertTrue(inst["ok"])

        claude_data = json.loads(claude_cfg.read_text(encoding="utf-8"))
        self.assertIn("other-server", claude_data["mcpServers"])
        self.assertIn("local-computer-use", claude_data["mcpServers"])
        self.assertEqual(claude_data["mcpServers"]["local-computer-use"]["args"], ["-m", "cu_mcp", "serve"])
        self.assertTrue(any(p.name.startswith("claude_desktop_config.json.bak.") for p in cfg_root.iterdir()))

        vscode_data = json.loads(vscode_cfg.read_text(encoding="utf-8"))
        self.assertIn("keep-me", vscode_data["servers"])
        self.assertEqual(vscode_data["servers"]["local-computer-use"]["type"], "stdio")

        codex_text = codex_cfg.read_text(encoding="utf-8")
        self.assertIn("[mcp_servers.other]", codex_text)
        self.assertIn("[mcp_servers.local-computer-use]", codex_text)

        uninst = uninstall_clients(clients=["claude-desktop", "vscode", "codex"], config_overrides=overrides)
        self.assertTrue(uninst["ok"])
        claude_after = json.loads(claude_cfg.read_text(encoding="utf-8"))
        self.assertIn("other-server", claude_after["mcpServers"])
        self.assertNotIn("local-computer-use", claude_after["mcpServers"])
        self.assertNotIn("[mcp_servers.local-computer-use]", codex_cfg.read_text(encoding="utf-8"))
        self.assertIn("[mcp_servers.other]", codex_cfg.read_text(encoding="utf-8"))

    def test_cli_doctor_and_install_dry_run(self) -> None:
        doc_proc = subprocess.run(
            [sys.executable, "-m", "cu_mcp", "doctor"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(doc_proc.returncode, 0, doc_proc.stderr)
        doc_json = json.loads(doc_proc.stdout)
        self.assertTrue(doc_json["ok"])
        self.assertEqual(doc_json["version"], __version__)

        dry_proc = subprocess.run(
            [sys.executable, "-m", "cu_mcp", "install", "--clients", "auto", "--dry-run"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(dry_proc.returncode, 0, dry_proc.stderr)
        dry_json = json.loads(dry_proc.stdout)
        self.assertTrue(dry_json["ok"])
        self.assertTrue(dry_json["dryRun"])


if __name__ == "__main__":
    unittest.main()
