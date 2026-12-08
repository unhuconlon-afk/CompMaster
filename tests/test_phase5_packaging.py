"""Phase 5 Plugin Packaging & Manifest Compliance Tests."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from package_plugin import ALLOWED_PLUGIN_JSON_KEYS, build_plugin_package, validate_plugin_package  # noqa: E402


class TestPhase5PluginPackaging(unittest.TestCase):
    def test_plugin_manifest_logo_rules_and_hooks_conform_to_spec(self) -> None:
        pj = json.loads((ROOT_DIR / "plugin.json").read_text(encoding="utf-8-sig"))
        self.assertEqual(pj["name"], "local-computer-use")
        self.assertTrue(set(pj.keys()).issubset(ALLOWED_PLUGIN_JSON_KEYS))
        self.assertEqual(pj["logo"], "assets/logo.svg")
        self.assertTrue((ROOT_DIR / pj["logo"]).exists())
        self.assertIn("<svg", (ROOT_DIR / "assets" / "logo.svg").read_text(encoding="utf-8"))
        self.assertEqual(len(pj.get("suggestedPrompts", [])), 3)

        rules_txt = (ROOT_DIR / "rules" / "AGENTS.md").read_text(encoding="utf-8-sig").lstrip()
        self.assertFalse(rules_txt.startswith("---"), "rules/AGENTS.md must not have YAML frontmatter")
        self.assertIn("cu pip", rules_txt)

        hooks = json.loads((ROOT_DIR / "hooks.json").read_text(encoding="utf-8-sig"))
        self.assertIn("cu-pretool-guard", hooks)

    def test_package_plugin_produces_clean_verified_zip_and_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            res = build_plugin_package(out_dir, source_root=ROOT_DIR)
            self.assertTrue(res["ok"], res)
            zip_path = Path(res["zipPath"])
            sums_path = Path(res["sumsPath"])
            self.assertTrue(zip_path.exists())
            self.assertTrue(sums_path.exists())

            val = validate_plugin_package(zip_path)
            self.assertTrue(val["ok"], val)
            self.assertGreaterEqual(val["fileCount"], 15)

            actual_zip_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            self.assertIn(actual_zip_sha, sums_path.read_text(encoding="utf-8"))

    def test_install_plugin_ps1_dry_run_succeeds_without_mutating_config(self) -> None:
        ps_exe = "powershell"
        proc = subprocess.run(
            [
                ps_exe,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ROOT_DIR / "scripts" / "install_plugin.ps1"),
                "-DryRun",
                "-SkipBuild",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["dryRun"])
        self.assertEqual(data["plugin"], "local-computer-use")


if __name__ == "__main__":
    unittest.main()
