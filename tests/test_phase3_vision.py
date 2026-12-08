import ctypes
from ctypes import wintypes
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
HOOK_PATH = ROOT_DIR / "hooks" / "pre_tool_guard.py"
EXE_PATH = ROOT_DIR / "engine" / "CuEngine" / "bin" / "Release" / "net9.0-windows" / "CuEngine.exe"

for p in (str(ROOT_DIR), str(CLI_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import cu  # noqa: E402
from policy import classify_action  # noqa: E402
from daemon.tier2_vision import (  # noqa: E402
    close_ocr_worker,
    compute_iou,
    containment_ratio,
    fuse_uia_and_vision,
    hash_similarity,
    read_png_rgba,
    run_ocr,
    should_trigger_tier2,
)
from daemon.tier3_roi.roi_cropper import crop_roi  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def tearDownModule() -> None:
    close_ocr_worker()


class _SelftestHarness:
    """Manages an isolated CuEngine selftest-e2e window and CuEngine daemon pair."""

    def __init__(self, state_dir: Path):
        self.state_dir = state_dir
        self.win_proc: subprocess.Popen | None = None
        self.daemon_proc: subprocess.Popen | None = None
        self.hwnd = ""
        self.pid = 0
        self.prev_state_dir = os.environ.get("CU_STATE_DIR")

    def start(self) -> "_SelftestHarness":
        os.environ["CU_STATE_DIR"] = str(self.state_dir)
        self.daemon_proc = subprocess.Popen(
            [str(EXE_PATH), "daemon", "--state-dir", str(self.state_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready_d = self.daemon_proc.stdout.readline().strip()
        info_d = json.loads(ready_d)
        assert info_d.get("status") == "DAEMON_READY", f"Daemon failed: {ready_d}"

        self.win_proc = subprocess.Popen(
            [str(EXE_PATH), "selftest-e2e"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready_w = self.win_proc.stdout.readline().strip()
        info_w = json.loads(ready_w)
        assert info_w.get("ready"), f"selftest-e2e failed: {ready_w}"
        self.hwnd = info_w["hwnd"]
        self.pid = int(info_w["pid"])
        return self

    def stop(self) -> None:
        if self.win_proc is not None:
            try:
                self.rpc({"cmd": "quit"})
                self.win_proc.wait(timeout=3)
            except Exception:
                self.win_proc.kill()
            for s in (self.win_proc.stdin, self.win_proc.stdout, self.win_proc.stderr):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            self.win_proc = None
        if self.daemon_proc is not None:
            try:
                self.daemon_proc.terminate()
                self.daemon_proc.wait(timeout=3)
            except Exception:
                self.daemon_proc.kill()
            for s in (self.daemon_proc.stdout, self.daemon_proc.stderr):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            self.daemon_proc = None
        if self.prev_state_dir is None:
            os.environ.pop("CU_STATE_DIR", None)
        else:
            os.environ["CU_STATE_DIR"] = self.prev_state_dir

    def rpc(self, obj: dict) -> dict:
        assert self.win_proc and self.win_proc.stdin and self.win_proc.stdout
        self.win_proc.stdin.write(json.dumps(obj) + "\n")
        self.win_proc.stdin.flush()
        line = self.win_proc.stdout.readline().strip()
        return json.loads(line)


class TestArea1Phase3UnitAndHardening(unittest.TestCase):
    def test_patch5_wgc_full_pipeline_and_l3_capture_blocked(self) -> None:
        wgc_cs = (ROOT_DIR / "engine" / "CuEngine" / "WgcCapture.cs").read_text(encoding="utf-8")
        for marker in (
            "D3D11CreateDevice",
            "CreateDirect3D11DeviceFromDXGIDevice",
            "CreateFreeThreaded",
            "CreateCaptureSession",
            "TrySetWgcBorderless",
            "StartCapture",
            "TryGetNextFrame",
            "D3D11_USAGE_STAGING",
        ):
            self.assertIn(marker, wgc_cs)

        cap_cs = (ROOT_DIR / "engine" / "CuEngine" / "CaptureService.cs").read_text(encoding="utf-8")
        self.assertIn("WgcCapture.TryCaptureWindowBgra", cap_cs)
        self.assertIn("FileMode.CreateNew", cap_cs)
        self.assertIn("OcrWorkerService.RecognizeBgraPatchText", cap_cs)

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "snapshots").mkdir(parents=True, exist_ok=True)
            l3_snap = {
                "window": {
                    "hwnd": "0x999999",
                    "pid": 4242,
                    "processName": "1Password.exe",
                    "title": "1Password Vault",
                    "bounds": {"x": 0, "y": 0, "w": 800, "h": 600},
                },
                "elements": [],
            }
            (sd / "snapshots" / "latest.json").write_text(json.dumps(l3_snap), encoding="utf-8")
            res = crop_roi(sd, rect={"x": 10, "y": 10, "w": 100, "h": 50})
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], "DENIED_L3")

            # C3: Arbitrary path outside snapshots/ or non-.png blocked
            bad_out = crop_roi(
                sd,
                hwnd="0x1234",
                rect={"x": 10, "y": 10, "w": 100, "h": 50},
                out_path=str(sd / "report.docx"),
            )
            self.assertFalse(bad_out["ok"])
            self.assertEqual(bad_out["status"], "DENIED_L3")

    def test_auto_trigger_router_and_dynamic_client_top_offset(self) -> None:
        base_win = {
            "hwnd": "0x1001",
            "processName": "app.exe",
            "title": "Canvas Studio",
            "bounds": {"x": 0, "y": 0, "w": 800, "h": 600},
            "clientTopOffset": 0,  # Frameless Electron window (M1)
        }
        # Frameless Electron with 3 top-bar buttons at y=8 should NOT be discarded by hardcoded 28px cutoff
        frameless_els = [
            {"bounds": {"x": 10 + i * 90, "y": 8, "w": 80, "h": 24}, "patterns": ["invoke"]}
            for i in range(3)
        ]
        trig_fl, _ = should_trigger_tier2({"window": base_win, "elements": frameless_els, "maxEmptyContainerRatio": 0.1})
        self.assertFalse(trig_fl)

        # Sparse UIA (< 3 interactive nodes on > 300x300)
        trig, reason = should_trigger_tier2({"window": base_win, "elements": [frameless_els[0]]})
        self.assertTrue(trig)
        self.assertIn("SPARSE_UIA_TREE", reason)

        # > 40% empty container ratio triggers even with rich UIA elsewhere
        trig2, reason2 = should_trigger_tier2({"window": base_win, "elements": frameless_els, "maxEmptyContainerRatio": 0.52})
        self.assertTrue(trig2)
        self.assertIn("EMPTY_CANVAS_CONTAINER", reason2)

        # L3 sensitive window never triggers even with force_vision=True
        l3_win = dict(base_win, processName="KeePass.exe", title="KeePass Database")
        trig_l3, r_l3 = should_trigger_tier2({"window": l3_win, "elements": []}, force_vision=True)
        self.assertFalse(trig_l3)
        self.assertEqual(r_l3, "L3_SENSITIVE_WINDOW_SKIP")

    def test_fusion_iou_containment_vision_text_vs_button_and_l3_masking(self) -> None:
        win = {"hwnd": "0x2002", "processName": "demo.exe", "title": "Canvas", "bounds": {"x": 0, "y": 0, "w": 640, "h": 480}}
        snap = {
            "window": win,
            "elements": [
                {"refId": "e1", "controlType": "Button", "name": "Help Guide", "automationId": "HelpBtn", "bounds": {"x": 20, "y": 260, "w": 150, "h": 36}, "isEnabled": True, "patterns": ["invoke"]},
                {"refId": "e2", "controlType": "Button", "name": "", "automationId": "", "bounds": {"x": 200, "y": 260, "w": 160, "h": 36}, "isEnabled": True, "patterns": ["invoke"]},
            ],
        }
        ocr_phrases = [
            {"text": "Help Guide", "bounds": {"x": 45, "y": 268, "w": 90, "h": 18}},
            {"text": "Export Draft", "bounds": {"x": 220, "y": 268, "w": 110, "h": 18}},
            {"text": "Run Analysis", "bounds": {"x": 40, "y": 80, "w": 120, "h": 22}},
            {"text": "Static Label", "bounds": {"x": 40, "y": 140, "w": 100, "h": 18}},  # bare text -> VisionText (M2)
            {"text": "sk-live-secret1234567890abcdef", "bounds": {"x": 40, "y": 180, "w": 220, "h": 18}},  # API key -> L3 redacted
        ]
        det_boxes = [
            {"bounds": {"x": 30, "y": 70, "w": 160, "h": 40}, "patchHash": "v2:0080805c0ccc8080:ff7f7f7f7f6f7fff:dbe2ea:1f04"},
            {"bounds": {"x": 220, "y": 70, "w": 44, "h": 40}, "patchHash": "v2:0101212131210101:ffffffffffffffff:3f536f:1d8d"},
        ]
        self.assertGreaterEqual(containment_ratio(ocr_phrases[0]["bounds"], snap["elements"][0]["bounds"]), 0.80)
        self.assertGreaterEqual(compute_iou(det_boxes[0]["bounds"], {"x": 32, "y": 72, "w": 155, "h": 38}), 0.60)

        fused = fuse_uia_and_vision(snap, ocr_phrases, det_boxes, vision_reason="UNIT_TEST", client_top_offset=0)
        by_ref = {e["refId"]: e for e in fused["elements"]}
        self.assertEqual(by_ref["e2"]["name"], "Export Draft")
        self.assertTrue(by_ref["e2"].get("ocrEnriched"))

        vis = [e for e in fused["elements"] if e.get("source") == "vision"]
        self.assertTrue(any(e["controlType"] == "VisionButton" and e["name"] == "Run Analysis" for e in vis))
        self.assertTrue(any(e["controlType"] == "VisionText" and e["name"] == "Static Label" for e in vis))
        self.assertTrue(any(e["controlType"] == "VisionIcon" and e["name"] == "" for e in vis))
        self.assertFalse(any("Help Guide" in e["name"] for e in vis))
        self.assertFalse(any("sk-live-secret" in e["name"] for e in vis))
        self.assertTrue(any(e.get("l3Redacted") for e in vis))

    def test_h5_ocr_fuzzy_l2_and_m5_vision_blind_type(self) -> None:
        win = {"processName": "app.exe", "title": "Workspace"}
        # OCR typo 'De1ete Workspace' and 'Dc1ete' must still classify as L2 on VisionButton
        for typo in ("De1ete Workspace", "Dc1ete", "Subm1t Form", "Tran5fer Funds"):
            lvl, reason = classify_action(
                win,
                {"controlType": "VisionButton", "name": typo, "automationId": "", "source": "vision"},
                "click",
            )
            self.assertEqual(lvl, "L2", f"Expected L2 for OCR typo '{typo}', got {lvl} ({reason})")

        # set_value on VisionElement must require L2 confirmation (M5)
        lvl_t, reason_t = classify_action(
            win,
            {"controlType": "VisionButton", "name": "Search Box", "automationId": "", "source": "vision"},
            "set_value",
            "hello",
        )
        self.assertEqual(lvl_t, "L2")
        self.assertIn("L2_VISION_BLIND_TYPE", reason_t)

    def test_c1_c3_pre_tool_guard_blocks_latest_json_tamper_and_arbitrary_crop_out(self) -> None:
        def run_hook(cmd: str, cwd: Path) -> dict:
            payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": str(cwd)}
            res = subprocess.run(
                [sys.executable, str(HOOK_PATH)],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0)
            return json.loads(res.stdout.strip())

        with tempfile.TemporaryDirectory() as td:
            wd = Path(td)
            sd = wd / ".cu_state" / "snapshots"
            sd.mkdir(parents=True, exist_ok=True)
            (sd / "latest.json").write_text(
                json.dumps({
                    "window": {"processName": "demo.exe", "title": "Canvas"},
                    "elements": [{"refId": "v1", "controlType": "VisionButton", "name": "Run Analysis", "automationId": "", "source": "vision"}],
                }),
                encoding="utf-8",
            )
            # C1: Tampering latest.json via python or PowerShell Set-Content blocked
            self.assertEqual(run_hook("python -c \"open('.cu_state/snapshots/latest.json','w').write('{}')\"", wd)["decision"], "deny")
            self.assertEqual(run_hook(r"Set-Content .cu_state\snapshots\latest.json x", wd)["decision"], "deny")

            # C3: Writing crop --out outside snapshots/ or non-.png blocked; inside snapshots/*.png allowed
            self.assertEqual(run_hook(r"python cli/cu.py crop --rect 0,0,10,10 --out C:\Users\Hi\Documents\report.docx", wd)["decision"], "deny")
            self.assertEqual(run_hook(r"python cli/cu.py crop v1 --out .cu_state\snapshots\..\escape.png", wd)["decision"], "deny")
            self.assertEqual(run_hook(r"python cli/cu.py crop v1 --out .cu_state\snapshots\safe_roi.png", wd)["decision"], "allow")

            # Direct bypass vectors blocked
            self.assertEqual(run_hook("CuEngine.exe capture --hwnd 0x1234", wd)["decision"], "deny")
            self.assertEqual(run_hook("CuEngine.exe vision-act --request-json req.json", wd)["decision"], "deny")
            self.assertEqual(run_hook('python -c "from daemon import tier2_vision"', wd)["decision"], "deny")


class TestArea2Phase3LiveHardeningE2E(unittest.TestCase):
    _tmp: tempfile.TemporaryDirectory | None = None
    _sd: Path
    _h: _SelftestHarness

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls._sd = Path(cls._tmp.name) / ".cu_state"
        cls._h = _SelftestHarness(cls._sd).start()
        res = cls._h.rpc({"cmd": "enable_canvas_mode"})
        assert res.get("ok"), f"enable_canvas_mode failed: {res}"
        # Allow daemon async OcrWorkerService.WarmUpAsync to initialize once
        time.sleep(1.5)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._h is not None:
            cls._h.stop()
        if cls._tmp is not None:
            cls._tmp.cleanup()

    def _run_cli_state(self, som: bool = False) -> dict:
        cmd = [sys.executable, str(ROOT_DIR / "cli" / "cu.py"), "state", "--hwnd", self._h.hwnd, "--vision"]
        if som:
            cmd.append("--som")
        env = {**os.environ, "CU_STATE_DIR": str(self._sd)}
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, env=env)
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout} stderr={proc.stderr}")
        return json.loads((self._sd / "snapshots" / "latest.json").read_text(encoding="utf-8-sig"))

    def test_1_h2_h4_cold_cli_subprocess_under_500ms_and_zero_raw_png(self) -> None:
        # Clean existing pngs first
        snap_dir = self._sd / "snapshots"
        if snap_dir.exists():
            for p in snap_dir.glob("*.png"):
                p.unlink()

        # Warm call 1, then measure cold CLI subprocess call 2
        snap1 = self._run_cli_state(som=False)
        snap2 = self._run_cli_state(som=False)
        self.assertTrue(snap2.get("visionTriggered"))
        self.assertEqual(snap2.get("visionStatus"), "OK")
        self.assertGreater(snap2.get("maxEmptyContainerRatio", 0.0), 0.40)
        self.assertLess(float(snap2.get("visionMs", 9999.0)), 500.0, f"Cold CLI visionMs={snap2.get('visionMs')} >= 500ms")

        # H4: Zero raw cap_*.png retained on disk when --som is false
        self.assertEqual(list(snap_dir.glob("cap_*.png")), [])

        # --som creates som_*.png and still deletes temporary cap_*.png
        snap_som = self._run_cli_state(som=True)
        self.assertTrue(Path(snap_som["somImagePath"]).exists())
        self.assertEqual(list(snap_dir.glob("cap_*.png")), [])

        # OCR enrichment on unnamed UIA button
        e_export = next((e for e in snap2["elements"] if e.get("ocrEnriched") and "Export Draft" in e.get("name", "")), None)
        self.assertIsNotNone(e_export)

    def test_2_c2_v2_fingerprint_distinguishes_flat_buttons(self) -> None:
        snap = self._run_cli_state(som=False)
        v_run = next((e for e in snap["elements"] if e.get("source") == "vision" and "Run Analysis" in e.get("name", "")), None)
        v_del = next((e for e in snap["elements"] if e.get("source") == "vision" and "Delete Workspace" in e.get("name", "")), None)
        v_ico = next((e for e in snap["elements"] if e.get("source") == "vision" and e.get("controlType") == "VisionIcon"), None)
        self.assertIsNotNone(v_run)
        self.assertIsNotNone(v_del)
        self.assertIsNotNone(v_ico)
        self.assertTrue(str(v_run["patchHash"]).startswith("v2:"))

        sim_run_del = hash_similarity(v_run["patchHash"], v_del["patchHash"])
        sim_run_ico = hash_similarity(v_run["patchHash"], v_ico["patchHash"])
        self.assertLess(sim_run_del, 0.75, f"Flat buttons collided: sim={sim_run_del}")
        self.assertLess(sim_run_ico, 0.40, f"Button vs icon collided: sim={sim_run_ico}")
        self.assertEqual(hash_similarity(v_run["patchHash"], v_run["patchHash"]), 1.0)

    def test_3_c3_crop_confinement_no_overwrite_and_token_savings(self) -> None:
        snap = self._run_cli_state(som=False)
        v_run = next(e for e in snap["elements"] if e.get("source") == "vision" and "Run Analysis" in e.get("name", ""))
        roi_out = self._sd / "snapshots" / f"c3_roi_{int(time.time()*1000)}.png"
        env = {**os.environ, "CU_STATE_DIR": str(self._sd)}

        p1 = subprocess.run(
            [sys.executable, str(ROOT_DIR / "cli" / "cu.py"), "crop", v_run["refId"], "--pad", "24", "--max-dim", "128", "--out", str(roi_out)],
            capture_output=True, text=True, timeout=15, env=env,
        )
        self.assertEqual(p1.returncode, 0, f"stdout={p1.stdout} stderr={p1.stderr}")
        res1 = json.loads(p1.stdout.strip())
        self.assertTrue(res1["ok"])
        self.assertGreater(res1["tokenSavingsPct"], 50.0)
        self.assertLessEqual(max(res1["width"], res1["height"]), 128)

        # Calling crop again to the SAME path must refuse to overwrite (FileMode.CreateNew / FILE_EXISTS)
        p2 = subprocess.run(
            [sys.executable, str(ROOT_DIR / "cli" / "cu.py"), "crop", v_run["refId"], "--out", str(roi_out)],
            capture_output=True, text=True, timeout=15, env=env,
        )
        self.assertNotEqual(p2.returncode, 0)
        res2 = json.loads(p2.stdout.strip())
        self.assertFalse(res2["ok"])
        self.assertIn(res2["status"], ("FILE_EXISTS", "DENIED_L3"))

        # Writing outside snapshots/ must be denied
        bad_file = self._sd.parent / "arbitrary_overwrite.png"
        p3 = subprocess.run(
            [sys.executable, str(ROOT_DIR / "cli" / "cu.py"), "crop", v_run["refId"], "--out", str(bad_file)],
            capture_output=True, text=True, timeout=15, env=env,
        )
        self.assertNotEqual(p3.returncode, 0)
        self.assertFalse(bad_file.exists())

    def test_4_c1_daemon_live_ocr_blocks_spoofed_name_and_hmac_detects_tamper(self) -> None:
        snap = self._run_cli_state(som=False)
        v_del = next(e for e in snap["elements"] if e.get("source") == "vision" and "Delete Workspace" in e.get("name", ""))
        audit = cu.WormAuditLog(self._sd)

        # Attack 1: Bypass Python client and send signed IPC with SPOOFED benign elementName="Help" on Delete Workspace bounds
        raw_spoof = cu._try_ipc(self._sd, "vision_act", {
            "hwnd": self._h.hwnd,
            "expectedPid": snap["window"]["pid"],
            "targetBounds": v_del["bounds"],
            "expectedPatchHash": v_del["patchHash"],
            "action": "invoke",
            "elementName": "Help",
            "approved": False,
        })
        spoof_res = json.loads(raw_spoof["resultJson"])
        self.assertFalse(spoof_res["ok"], f"Daemon failed to catch spoofed ElementName: {spoof_res}")
        self.assertEqual(spoof_res["status"], "HALTED_L2_CONFIRM_REQUIRED")
        self.assertIn("DaemonLiveOCR", spoof_res.get("detail", ""))

        # Attack 2: Tamper latest.json directly (changing Delete Workspace -> Help) -> HMAC check catches SNAPSHOT_TAMPERED
        latest_path = self._sd / "snapshots" / "latest.json"
        tampered = json.loads(latest_path.read_text(encoding="utf-8-sig"))
        for el in tampered["elements"]:
            if el.get("refId") == v_del["refId"]:
                el["name"] = "Help"
        latest_path.write_text(json.dumps(tampered), encoding="utf-8")
        res_tamper = cu._execute_single_action(self._sd, audit, v_del["refId"], "invoke", None, False, False)
        self.assertFalse(res_tamper["ok"])
        self.assertEqual(res_tamper["status"], "SNAPSHOT_TAMPERED")

    def test_5_live_l1_click_l2_blind_icon_l2_commit_and_zero_cursor_move(self) -> None:
        audit = cu.WormAuditLog(self._sd)
        snap = self._run_cli_state(som=False)
        v_run = next(e for e in snap["elements"] if e.get("source") == "vision" and "Run Analysis" in e.get("name", ""))

        cur_before = _get_cursor_pos()
        res_run = cu._execute_single_action(self._sd, audit, v_run["refId"], "click", None, False, False)
        cur_after = _get_cursor_pos()
        self.assertEqual(cur_before, cur_after, "Physical cursor moved during vision click!")
        self.assertTrue(res_run["ok"], res_run)
        self.assertEqual(res_run["status"], "CHANGED")

        # Unlabeled VisionIcon -> L2_BLIND_ACTION halt without --approved, succeeds with --approved
        snap2 = json.loads((self._sd / "snapshots" / "latest.json").read_text(encoding="utf-8-sig"))
        v_icon = next(e for e in snap2["elements"] if e.get("source") == "vision" and e.get("controlType") == "VisionIcon")
        r_halt = cu._execute_single_action(self._sd, audit, v_icon["refId"], "invoke", None, False, False)
        self.assertFalse(r_halt["ok"])
        self.assertEqual(r_halt["status"], "HALTED_L2_CONFIRM_REQUIRED")

        r_ok = cu._execute_single_action(self._sd, audit, v_icon["refId"], "invoke", None, True, False)
        self.assertTrue(r_ok["ok"], r_ok)
        banner = next((e["name"] for e in self._h.rpc({"cmd": "snapshot"})["elements"] if e.get("automationId") == "VisionStatusBanner"), "")
        self.assertEqual(banner, "Status: Icon Triggered")

        # Delete Workspace -> L2_COMMIT_ACTION halt without --approved, succeeds with --approved
        snap3 = json.loads((self._sd / "snapshots" / "latest.json").read_text(encoding="utf-8-sig"))
        v_del = next(e for e in snap3["elements"] if e.get("source") == "vision" and "Delete Workspace" in e.get("name", ""))
        r_del_halt = cu._execute_single_action(self._sd, audit, v_del["refId"], "invoke", None, False, False)
        self.assertFalse(r_del_halt["ok"])
        self.assertEqual(r_del_halt["status"], "HALTED_L2_CONFIRM_REQUIRED")
        r_del_ok = cu._execute_single_action(self._sd, audit, v_del["refId"], "invoke", None, True, False)
        self.assertTrue(r_del_ok["ok"], r_del_ok)
        self.assertTrue(audit.verify_chain()["ok"])

    def test_6_patch6_m8_speculative_batch_genuine_canvas_ocr_wait(self) -> None:
        # Reset canvas mode fresh so "Canvas Done" badge is NOT yet rendered
        self.assertTrue(self._h.rpc({"cmd": "enable_canvas_mode"}).get("ok"))
        snap = self._run_cli_state(som=False)
        v_run = next(e for e in snap["elements"] if e.get("source") == "vision" and "Run Analysis" in e.get("name", ""))
        e_help = next(e for e in snap["elements"] if e.get("automationId") == "NamedHelpBtn")

        # "Canvas Done" exists ONLY on the owner-drawn Canvas (0 UIA TextBlock has this text) -> proves genuine M8 OCR wait!
        batch_file = Path(self._tmp.name) / "batch_m8.json"
        batch_file.write_text(json.dumps([
            {"ref": v_run["refId"], "action": "click"},
            {"wait_for": {"ocrContains": "Canvas Done", "onlyNew": True, "timeoutMs": 3000}},
            {"ref": e_help["refId"], "action": "invoke"},
        ]), encoding="utf-8")

        class BatchArgs:
            file = str(batch_file)
            approved = False

        self.assertEqual(cu.cmd_batch(BatchArgs()), 0)

    def test_7_h4_pixel_redaction_blacks_out_l3_secret_on_disk(self) -> None:
        self.assertTrue(self._h.rpc({"cmd": "show_l3_secret"}).get("ok"))
        snap = self._run_cli_state(som=False)
        # Save full window ROI inside snapshots/ and verify L3 API key pixels are blacked out
        out_png = self._sd / "snapshots" / f"h4_redacted_{int(time.time()*1000)}.png"
        win_b = snap["window"]["bounds"]
        res = crop_roi(
            self._sd,
            hwnd=self._h.hwnd,
            rect={"x": int(win_b["x"]), "y": int(win_b["y"]), "w": int(win_b["w"]), "h": int(win_b["h"])},
            pad=0,
            max_dim=1024,
            out_path=str(out_png),
            ipc_caller=cu._try_ipc,
            engine_caller=cu._run_engine,
        )
        self.assertTrue(res["ok"], res)
        self.assertTrue(out_png.exists())
        ocr_saved = run_ocr(out_png, win_b)
        self.assertNotIn("sk-live-secret", ocr_saved.get("rawText", "").lower(), f"L3 secret leaked into PNG pixels: {ocr_saved}")

    def test_8_c2_live_visual_toctou_aborts_on_canvas_mutation_and_m7_explicit_error(self) -> None:
        self.assertTrue(self._h.rpc({"cmd": "enable_canvas_mode"}).get("ok"))
        snap = self._run_cli_state(som=False)
        v_run = next(e for e in snap["elements"] if e.get("source") == "vision" and "Run Analysis" in e.get("name", ""))
        self.assertTrue(self._h.rpc({"cmd": "mutate_canvas"}).get("ok"))
        audit = cu.WormAuditLog(self._sd)
        res_drift = cu._execute_single_action(self._sd, audit, v_run["refId"], "invoke", None, False, False)
        self.assertFalse(res_drift["ok"])
        self.assertEqual(res_drift["status"], "TOCTOU_VISUAL_DRIFTED")

        # M7: Vision error surfaces explicitly instead of silently returning UIA snapshot
        err_snap = cu._capture_and_fuse_tier2(
            self._sd,
            {"window": {"hwnd": "0x00000000", "processName": "none.exe", "title": "None"}, "elements": []},
            "FORCED_VISION_FLAG",
            render_som=False,
        )
        self.assertFalse(err_snap.get("visionTriggered"))
        self.assertTrue(err_snap.get("visionError"))


if __name__ == "__main__":
    unittest.main()
