import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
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
from audit_worm import WormAuditLog  # noqa: E402
from daemon.skill_compiler import (  # noqa: E402
    SkillCompilationError,
    SkillStore,
    TraceRecorder,
    attempt_heal,
    compile_skill_from_traces,
    evaluate_postcondition_py,
    run_compiled_skill,
)


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _eval_hook(cmd_line: str, cwd: Path, state_dir: Path | None = None) -> dict:
    env = dict(os.environ)
    if state_dir is not None:
        env["CU_STATE_DIR"] = str(state_dir)
    payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd_line}}, "cwd": str(cwd)}
    proc = subprocess.run(
        [sys.executable, str(HOOK_PATH)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )
    assert proc.returncode == 0, f"Hook failed: {proc.stderr}"
    return json.loads(proc.stdout.strip())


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


def _find_ref_by_autoid(state_dir: Path, auto_id: str) -> str:
    snap = json.loads((state_dir / "snapshots" / "latest.json").read_text(encoding="utf-8-sig"))
    for el in snap.get("elements", []):
        if el.get("automationId") == auto_id:
            return str(el["refId"])
    raise AssertionError(f"AutomationId '{auto_id}' not found in snapshot")


def _record_save_draft_run(state_dir: Path, audit: WormAuditLog, hwnd: str, recipient: str, amount: str, label: str) -> None:
    rec = TraceRecorder(state_dir)
    rec.start_trace(label=label)
    # Refresh snapshot from daemon IPC
    ipc_s = cu._try_ipc(state_dir, "snapshot", {"hwnd": hwnd})
    assert ipc_s and ipc_s.get("ok"), f"Snapshot IPC failed: {ipc_s}"
    cu.save_snapshot_and_render(state_dir, json.loads(ipc_s["resultJson"]))

    r_ref = _find_ref_by_autoid(state_dir, "RecipientInput")
    res1 = cu._execute_single_action(state_dir, audit, r_ref, "set_value", recipient, approved=False, require_fg=False)
    assert res1["ok"], res1

    a_ref = _find_ref_by_autoid(state_dir, "AmountInput")
    res2 = cu._execute_single_action(state_dir, audit, a_ref, "set_value", amount, approved=False, require_fg=False)
    assert res2["ok"], res2

    b_ref = _find_ref_by_autoid(state_dir, "SaveDraftBtn")
    res3 = cu._execute_single_action(state_dir, audit, b_ref, "invoke", None, approved=False, require_fg=False)
    assert res3["ok"], res3

    end = rec.end_trace()
    assert end["ok"] and end["stepCount"] == 3, end


def _sample_trace(trace_id: str, recipient: str, amount: str, auto_id_btn: str = "SaveDraftBtn", btn_name: str = "Save Draft") -> dict:
    return {
        "traceId": trace_id,
        "targetWindow": {"source": "desktop", "processName": "CuEngine", "title": "CuTransferWorkflowApp", "origin": ""},
        "steps": [
            {
                "stepIndex": 0,
                "source": "uia",
                "action": "set_value",
                "val": recipient,
                "policyLevel": "L1",
                "locator": {"automationId": "RecipientInput", "controlType": "Edit", "name": "Recipient", "className": "TextBox", "relX": 0.22, "relY": 0.12},
                "postValue": recipient,
                "postTextChanges": [],
            },
            {
                "stepIndex": 1,
                "source": "uia",
                "action": "set_value",
                "val": amount,
                "policyLevel": "L1",
                "locator": {"automationId": "AmountInput", "controlType": "Edit", "name": "Amount", "className": "TextBox", "relX": 0.14, "relY": 0.21},
                "postValue": amount,
                "postTextChanges": [],
            },
            {
                "stepIndex": 2,
                "source": "uia",
                "action": "invoke",
                "val": None,
                "policyLevel": "L2" if "Send" in btn_name else "L1",
                "locator": {"automationId": auto_id_btn, "controlType": "Button", "name": btn_name, "className": "Button", "relX": 0.12, "relY": 0.45},
                "postValue": None,
                "postTextChanges": [
                    {"automationId": "StatusBanner", "controlType": "Text", "name": f"Draft saved for {recipient}", "valuePreview": ""}
                ],
            },
        ],
    }


class TestPhase4SkillCompiler(unittest.TestCase):
    def test_compile_requires_two_traces_and_rejects_l3(self) -> None:
        t1 = _sample_trace("tr_1", "Alice", "100")
        t2 = _sample_trace("tr_2", "Bob", "250")

        with self.assertRaises(SkillCompilationError) as ctx1:
            compile_skill_from_traces("draft_one", [t1])
        self.assertEqual(ctx1.exception.code, "INSUFFICIENT_TRACES")

        l3_trace = _sample_trace("tr_l3", "sk-live-secret1234567890abcdef", "99")
        with self.assertRaises(SkillCompilationError) as ctx2:
            compile_skill_from_traces("draft_l3", [t1, l3_trace])
        self.assertEqual(ctx2.exception.code, "L3_NOT_COMPILABLE")

        compiled = compile_skill_from_traces("save_draft", [t1, t2])
        self.assertEqual(compiled["version"], 1)
        self.assertFalse(compiled["requiresApproval"])
        props = compiled["inputSchema"]["properties"]
        self.assertEqual(list(props.keys()), ["arg_0", "arg_1"])
        self.assertEqual(props["arg_0"]["type"], "string")
        self.assertEqual(props["arg_1"]["type"], "number")
        self.assertEqual(compiled["steps"][0]["valTemplate"], "$arg_0")
        self.assertEqual(compiled["steps"][0]["postcondition"]["kind"], "value_equals")
        self.assertEqual(compiled["steps"][2]["postcondition"]["kind"], "text_contains")
        self.assertEqual(compiled["steps"][2]["postcondition"]["expected"], "Draft saved for $arg_0")
        self.assertEqual(compiled["finalPostcondition"]["expected"], "Draft saved for $arg_0")

    def test_live_replay_under_100ms_zero_tokens_and_zero_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            h = _SelftestHarness(state_dir).start()
            try:
                audit = WormAuditLog(state_dir)
                _record_save_draft_run(state_dir, audit, h.hwnd, "Alice", "100", "run1")
                _record_save_draft_run(state_dir, audit, h.hwnd, "Bob", "250", "run2")

                traces = TraceRecorder(state_dir).list_traces(include_active=False)
                self.assertEqual(len(traces), 2)

                skill = compile_skill_from_traces("save_draft_live", traces)
                store = SkillStore(state_dir)
                store.save(skill)

                cursor_before = _get_cursor_pos()
                res = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="save_draft_live",
                    args=["Charlie", "500"],
                    hwnd=h.hwnd,
                    ipc_caller=cu._try_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                )
                cursor_after = _get_cursor_pos()

                self.assertTrue(res["ok"], res)
                self.assertEqual(res["status"], "OK")
                self.assertEqual(res["llmTokens"], 0)
                self.assertEqual(res["healsPerformed"], 0)
                self.assertLess(res["avgStepMs"], 100.0, f"Expected <100ms/step, got {res['avgStepMs']}ms ({res['steps']})")
                self.assertEqual(cursor_before, cursor_after)

                snap = h.rpc({"cmd": "snapshot"})
                banner = next(e for e in snap["elements"] if e["automationId"] == "StatusBanner")
                self.assertEqual(banner["name"], "Draft saved for Charlie")

                chain = audit.verify_chain()
                self.assertTrue(chain["ok"], chain)
            finally:
                h.stop()

    def test_all_8_postcondition_primitives_and_file_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            h = _SelftestHarness(state_dir).start()
            try:
                def check_pc(pc: dict, pre_hash: str = "") -> dict:
                    ipc = cu._try_ipc(state_dir, "verify_postcondition", {
                        "hwnd": h.hwnd,
                        "postcondition": pc,
                        "preHash": pre_hash,
                        "stateDir": str(state_dir),
                    })
                    assert ipc and ipc.get("resultJson"), f"IPC verify_postcondition failed: {ipc}"
                    return json.loads(ipc["resultJson"])

                # 1. element_exists (pass + fail)
                self.assertTrue(check_pc({"kind": "element_exists", "automationId": "SaveDraftBtn", "controlType": "Button", "timeoutMs": 150})["ok"])
                self.assertFalse(check_pc({"kind": "element_exists", "automationId": "NoSuchControl", "timeoutMs": 80})["ok"])

                # 2. element_gone (pass + fail)
                self.assertTrue(check_pc({"kind": "element_gone", "automationId": "NoSuchControl", "timeoutMs": 150})["ok"])
                self.assertFalse(check_pc({"kind": "element_gone", "automationId": "SaveDraftBtn", "timeoutMs": 80})["ok"])

                # 3. window_title_contains (pass + fail)
                self.assertTrue(check_pc({"kind": "window_title_contains", "expected": "CuTransferWorkflowApp", "timeoutMs": 150})["ok"])
                self.assertFalse(check_pc({"kind": "window_title_contains", "expected": "NonExistentWindowTitle", "timeoutMs": 80})["ok"])

                # 4. value_equals & 5. text_contains & 6. toggle_state & 7. tree_hash_changed
                pre_snap = h.rpc({"cmd": "snapshot"})
                pre_hash = pre_snap["treeHash"]
                urgent_ref = [e for e in pre_snap["elements"] if e["automationId"] == "UrgentToggle"][0]
                cu._try_ipc(state_dir, "replay_step", {
                    "hwnd": h.hwnd,
                    "expectedPid": h.pid,
                    "locator": {"automationId": "RecipientInput", "controlType": "Edit", "name": "Recipient", "className": "TextBox"},
                    "action": "set_value",
                    "value": "PostCondUser",
                    "stateDir": str(state_dir),
                })
                cu._try_ipc(state_dir, "replay_step", {
                    "hwnd": h.hwnd,
                    "expectedPid": h.pid,
                    "locator": {"automationId": "UrgentToggle", "controlType": "CheckBox", "name": urgent_ref["name"], "className": "CheckBox"},
                    "action": "toggle",
                    "stateDir": str(state_dir),
                })

                self.assertTrue(check_pc({"kind": "value_equals", "automationId": "RecipientInput", "controlType": "Edit", "expected": "PostCondUser", "timeoutMs": 150})["ok"])
                self.assertFalse(check_pc({"kind": "value_equals", "automationId": "RecipientInput", "controlType": "Edit", "expected": "Mismatch", "timeoutMs": 80})["ok"])
                self.assertTrue(check_pc({"kind": "text_contains", "automationId": "StatusBanner", "controlType": "Text", "expected": "Status: Ready", "timeoutMs": 150})["ok"])
                self.assertTrue(check_pc({"kind": "toggle_state", "automationId": "UrgentToggle", "controlType": "CheckBox", "expected": "On", "timeoutMs": 150})["ok"])
                self.assertFalse(check_pc({"kind": "toggle_state", "automationId": "UrgentToggle", "controlType": "CheckBox", "expected": "Off", "timeoutMs": 80})["ok"])
                self.assertTrue(check_pc({"kind": "tree_hash_changed", "expected": pre_hash, "timeoutMs": 150})["ok"])

                # 8. file_exists (Tier 0 confined)
                safe_out = Path(td) / "report_ok.txt"
                safe_out.write_text("done", encoding="utf-8")
                ok_f, _ = evaluate_postcondition_py({"kind": "file_exists", "expected": str(safe_out)}, None)
                self.assertTrue(ok_f)

                bad_l3, detail_l3 = evaluate_postcondition_py({"kind": "file_exists", "expected": str(state_dir / "session.key")}, None)
                self.assertFalse(bad_l3)
                self.assertIn("DENIED_L3", detail_l3)

                bad_trav, detail_trav = evaluate_postcondition_py({"kind": "file_exists", "expected": "C:\\Users\\Hi\\.ssh\\id_rsa"}, None)
                self.assertFalse(bad_trav)
                self.assertIn("DENIED_L3", detail_trav)
            finally:
                h.stop()

    def test_live_self_healing_resigns_skill_and_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            h = _SelftestHarness(state_dir).start()
            try:
                audit = WormAuditLog(state_dir)
                _record_save_draft_run(state_dir, audit, h.hwnd, "Alice", "100", "run1")
                _record_save_draft_run(state_dir, audit, h.hwnd, "Bob", "250", "run2")

                skill = compile_skill_from_traces("heal_draft", TraceRecorder(state_dir).list_traces(include_active=False))
                store = SkillStore(state_dir)
                store.save(skill)

                # Mutate live app AutomationId + move button
                ren = h.rpc({"cmd": "rename_automation_id", "oldId": "SaveDraftBtn", "newId": "SaveDraftBtn_v2"})
                self.assertTrue(ren["ok"])
                h.rpc({"cmd": "move_button", "automationId": "SaveDraftBtn_v2", "dx": 15, "dy": 20})

                # Run 1: triggers bounded SelfHealer, updates locator, bumps version -> 2, re-signs HMAC
                res1 = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="heal_draft",
                    args=["Dana", "750"],
                    hwnd=h.hwnd,
                    ipc_caller=cu._try_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                )
                self.assertTrue(res1["ok"], res1)
                self.assertEqual(res1["healsPerformed"], 1)
                self.assertEqual(res1["version"], 2)

                reloaded = store.load("heal_draft", verify_hmac=True)
                self.assertEqual(reloaded["steps"][2]["locator"]["automationId"], "SaveDraftBtn_v2")
                self.assertTrue(any(e["status"] == "SKILL_SELF_HEALED" for e in audit.list_recent(limit=20)))

                # Run 2: fast-path hit directly on SaveDraftBtn_v2 with 0 heals
                res2 = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="heal_draft",
                    args=["Eve", "900"],
                    hwnd=h.hwnd,
                    ipc_caller=cu._try_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                )
                self.assertTrue(res2["ok"], res2)
                self.assertEqual(res2["healsPerformed"], 0)
                self.assertEqual(res2["steps"][2]["matchedStrategy"], "automation_id")

                # Ambiguity rejection test (2 identical candidates with margin < 0.15)
                amb_step = {
                    "stepIndex": 0,
                    "source": "uia",
                    "action": "invoke",
                    "policyLevel": "L1",
                    "locator": {"automationId": "MissingBtn", "controlType": "Button", "name": "Duplicate Action", "className": "Button", "relX": 0.50, "relY": 0.50},
                }
                amb_snap = {
                    "window": {"hwnd": "0x1", "processName": "App", "title": "Main", "bounds": {"x": 0, "y": 0, "w": 500, "h": 500}},
                    "elements": [
                        {"controlType": "Button", "name": "Duplicate Action", "automationId": "DupA", "className": "Button", "isEnabled": True, "patterns": ["invoke"], "bounds": {"x": 200, "y": 240, "w": 90, "h": 30}},
                        {"controlType": "Button", "name": "Duplicate Action", "automationId": "DupB", "className": "Button", "isEnabled": True, "patterns": ["invoke"], "bounds": {"x": 210, "y": 245, "w": 90, "h": 30}},
                    ],
                }
                amb_res = attempt_heal(state_dir, "0x1", amb_snap["window"], amb_step, None, live_snap_override=amb_snap)
                self.assertFalse(amb_res["healed"])
                self.assertEqual(amb_res["status"], "HEAL_AMBIGUOUS")

                # MAX_HEALS_PER_RUN cap (2 heals succeed; 3rd broken step stops with HEAL_LIMIT_EXCEEDED)
                cap_traces = []
                for idx_t, (r_val, a_val) in enumerate([("One", "11"), ("Two", "22")], start=1):
                    cap_traces.append({
                        "traceId": f"cap_{idx_t}",
                        "targetWindow": {"source": "desktop", "processName": "CuEngine", "title": "CuTransferWorkflowApp", "origin": ""},
                        "steps": [
                            {
                                "stepIndex": 0,
                                "source": "uia",
                                "action": "set_value",
                                "val": r_val,
                                "policyLevel": "L1",
                                "locator": {"automationId": "MissingRecip_OLD", "controlType": "Edit", "name": "Recipient", "className": "TextBox", "relX": 0.22, "relY": 0.12},
                                "postValue": r_val,
                                "postTextChanges": [],
                            },
                            {
                                "stepIndex": 1,
                                "source": "uia",
                                "action": "set_value",
                                "val": a_val,
                                "policyLevel": "L1",
                                "locator": {"automationId": "MissingAmt_OLD", "controlType": "Edit", "name": "Amount", "className": "TextBox", "relX": 0.14, "relY": 0.21},
                                "postValue": a_val,
                                "postTextChanges": [],
                            },
                            {
                                "stepIndex": 2,
                                "source": "uia",
                                "action": "invoke",
                                "val": None,
                                "policyLevel": "L1",
                                "locator": {"automationId": "MissingSaveBtn_OLD", "controlType": "Button", "name": "Save Draft", "className": "Button", "relX": 0.12, "relY": 0.45},
                                "postValue": None,
                                "postTextChanges": [],
                            },
                        ],
                    })
                cap_skill = compile_skill_from_traces("cap_heal_skill", cap_traces)
                store.save(cap_skill)
                res_cap = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="cap_heal_skill",
                    args=["Three", "33"],
                    hwnd=h.hwnd,
                    ipc_caller=cu._try_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                )
                self.assertFalse(res_cap["ok"])
                self.assertEqual(res_cap["status"], "HEAL_LIMIT_EXCEEDED")
                self.assertEqual(res_cap["healsPerformed"], 2)
            finally:
                h.stop()

    def test_cli_skill_mine_list_show_run_delete_and_vision_heal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            h = _SelftestHarness(state_dir).start()
            try:
                audit = WormAuditLog(state_dir)
                _record_save_draft_run(state_dir, audit, h.hwnd, "Alice", "100", "r1")
                _record_save_draft_run(state_dir, audit, h.hwnd, "Bob", "250", "r2")

                env = dict(os.environ)
                env["CU_STATE_DIR"] = str(state_dir)

                def run_cu(*args_cli: str) -> subprocess.CompletedProcess:
                    return subprocess.run(
                        [sys.executable, str(CLI_DIR / "cu.py"), *args_cli],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=20,
                    )

                p_mine = run_cu("skill", "mine", "--min-runs", "2")
                self.assertEqual(p_mine.returncode, 0, p_mine.stderr)
                mined = json.loads(p_mine.stdout)
                self.assertTrue(mined["ok"] and len(mined["compiled"]) == 1, mined)
                mined_id = mined["compiled"][0]["skillId"]

                p_list = run_cu("skill", "list")
                self.assertEqual(p_list.returncode, 0, p_list.stderr)
                listed = json.loads(p_list.stdout)
                self.assertEqual(listed["skills"][0]["skillId"], mined_id)

                p_run = run_cu("skill", "run", mined_id, "--args", '["CLIUser","888"]', "--hwnd", h.hwnd)
                self.assertEqual(p_run.returncode, 0, p_run.stdout + p_run.stderr)
                run_out = json.loads(p_run.stdout)
                self.assertTrue(run_out["ok"], run_out)
                self.assertEqual(run_out["llmTokens"], 0)
                self.assertLess(run_out["avgStepMs"], 100.0)

                p_del = run_cu("skill", "delete", mined_id)
                self.assertEqual(p_del.returncode, 0, p_del.stderr)
                self.assertFalse(SkillStore(state_dir).skill_path(mined_id).exists())

                # Vision Tier B self-heal candidate scoring & L2 vision heal refusal
                vis_step = {
                    "stepIndex": 0,
                    "source": "vision",
                    "action": "invoke",
                    "policyLevel": "L1",
                    "locator": {
                        "automationId": "",
                        "controlType": "VisionButton",
                        "name": "Run Analysis",
                        "className": "LocalVision",
                        "relX": 0.20,
                        "relY": 0.15,
                        "patchHash": "v2:0f0f0f0f0f0f0f0f:1111111111111111:f0f5fc:0400",
                    },
                }
                vis_snap = {
                    "window": {"hwnd": h.hwnd, "processName": "CuEngine", "title": "CuTransferWorkflowApp", "bounds": {"x": 0, "y": 0, "w": 640, "h": 440}},
                    "elements": [
                        {
                            "refId": "v1",
                            "source": "vision",
                            "controlType": "VisionButton",
                            "name": "Run Analysis",
                            "automationId": "",
                            "isEnabled": True,
                            "bounds": {"x": 100, "y": 55, "w": 180, "h": 44},
                            "patchHash": "v2:0f0f0f0f0f0f0f0f:1111111111111111:f0f5fc:0400",
                        },
                        {
                            "refId": "v2",
                            "source": "vision",
                            "controlType": "VisionButton",
                            "name": "Delete Workspace",
                            "automationId": "",
                            "isEnabled": True,
                            "bounds": {"x": 320, "y": 55, "w": 180, "h": 44},
                            "patchHash": "v2:aaaaaaaaaaaaaaaa:9999999999999999:fdf2f2:0800",
                        },
                    ],
                }
                v_heal = attempt_heal(state_dir, h.hwnd, vis_snap["window"], vis_step, None, vision_snap_override=vis_snap)
                self.assertTrue(v_heal["healed"], v_heal)
                self.assertEqual(v_heal["newLocator"]["name"], "Run Analysis")

                vis_l2_step = dict(vis_step)
                vis_l2_step["policyLevel"] = "L2"
                vis_l2_step["locator"] = {**vis_step["locator"], "name": "Delete Workspace"}
                v_l2_refuse = attempt_heal(state_dir, h.hwnd, vis_snap["window"], vis_l2_step, None, vision_snap_override=vis_snap)
                self.assertFalse(v_l2_refuse["healed"])
                self.assertEqual(v_l2_refuse["status"], "HEAL_REQUIRES_HUMAN_L2")
            finally:
                h.stop()

    def test_security_tamper_l2_option_a_heal_refusal_l3_args_and_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            h = _SelftestHarness(state_dir).start()
            try:
                audit = WormAuditLog(state_dir)
                # Build L2 Send Transfer traces (Option A)
                t_l2_1 = _sample_trace("tr_l2_1", "Alice", "120", auto_id_btn="SendTransferBtn", btn_name="Send Transfer")
                t_l2_1["steps"][2]["postTextChanges"] = [{"automationId": "StatusBanner", "controlType": "Text", "name": "Transfer Sent: 120", "valuePreview": ""}]
                t_l2_2 = _sample_trace("tr_l2_2", "Bob", "250", auto_id_btn="SendTransferBtn", btn_name="Send Transfer")
                t_l2_2["steps"][2]["postTextChanges"] = [{"automationId": "StatusBanner", "controlType": "Text", "name": "Transfer Sent: 250", "valuePreview": ""}]

                l2_skill = compile_skill_from_traces("send_transfer_skill", [t_l2_1, t_l2_2])
                self.assertTrue(l2_skill["requiresApproval"])
                store = SkillStore(state_dir)
                store.save(l2_skill)

                # Hook always forces confirmation on L2 compiled skill (even with --approved)
                d_l2_no_flag = _eval_hook(f'cu skill run send_transfer_skill --args \'["Zoe","320"]\' --state-dir "{state_dir}"', ROOT_DIR, state_dir)
                self.assertEqual(d_l2_no_flag["decision"], "force_ask")
                d_l2_with_flag = _eval_hook(f'cu skill run send_transfer_skill --args \'["Zoe","320"]\' --approved --state-dir "{state_dir}"', ROOT_DIR, state_dir)
                self.assertEqual(d_l2_with_flag["decision"], "force_ask")

                # Hook denies L3 secret in --args and blocks direct skill/trace writes + direct CuEngine replay-step
                d_l3_arg = _eval_hook(f'cu skill run send_transfer_skill --args \'["sk-live-secret1234567890abcdef","10"]\' --approved --state-dir "{state_dir}"', ROOT_DIR, state_dir)
                self.assertEqual(d_l3_arg["decision"], "deny")
                d_tamper_cmd = _eval_hook(f'powershell -Command "Set-Content .cu_state\\skills\\send_transfer_skill.json {{}}"', ROOT_DIR, state_dir)
                self.assertEqual(d_tamper_cmd["decision"], "deny")
                d_bypass = _eval_hook('CuEngine.exe replay-step --request-json foo.json', ROOT_DIR, state_dir)
                self.assertEqual(d_bypass["decision"], "deny")
                d_import = _eval_hook('python -c "from daemon.skill_compiler import run_compiled_skill"', ROOT_DIR, state_dir)
                self.assertEqual(d_import["decision"], "deny")

                # Runtime L2 without --approved -> HALTED_L2_CONFIRM_REQUIRED
                res_unapproved = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="send_transfer_skill",
                    args=["Zoe", "320"],
                    hwnd=h.hwnd,
                    ipc_caller=cu._try_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                    approved=False,
                )
                self.assertFalse(res_unapproved["ok"])
                self.assertEqual(res_unapproved["status"], "HALTED_L2_CONFIRM_REQUIRED")

                # Runtime L3 in args -> DENIED_L3
                res_l3 = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="send_transfer_skill",
                    args=["sk-live-secret1234567890abcdef", "320"],
                    hwnd=h.hwnd,
                    ipc_caller=cu._try_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                    approved=True,
                )
                self.assertFalse(res_l3["ok"])
                self.assertEqual(res_l3["status"], "DENIED_L3")

                # Runtime L2 with --approved -> OK
                res_approved = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="send_transfer_skill",
                    args=["Zoe", "320"],
                    hwnd=h.hwnd,
                    ipc_caller=cu._try_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                    approved=True,
                )
                self.assertTrue(res_approved["ok"], res_approved)
                self.assertEqual(res_approved["steps"][2]["postconditionPassed"], True)

                # Rename SendTransferBtn -> SendTransferBtn_v2: SelfHealer MUST REFUSE auto-heal for L2!
                h.rpc({"cmd": "rename_automation_id", "oldId": "SendTransferBtn", "newId": "SendTransferBtn_v2"})
                res_l2_heal_refused = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="send_transfer_skill",
                    args=["Zoe", "400"],
                    hwnd=h.hwnd,
                    ipc_caller=cu._try_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                    approved=True,
                )
                self.assertFalse(res_l2_heal_refused["ok"])
                self.assertEqual(res_l2_heal_refused["status"], "HEAL_REQUIRES_HUMAN_L2")

                # Tamper HMAC on disk -> SKILL_TAMPERED in both runtime and hook
                skill_file = state_dir / "skills" / "send_transfer_skill.json"
                tampered = json.loads(skill_file.read_text(encoding="utf-8-sig"))
                tampered["requiresApproval"] = False
                skill_file.write_text(json.dumps(tampered), encoding="utf-8")

                res_tampered = run_compiled_skill(state_dir=state_dir, skill_id="send_transfer_skill", args=["Zoe", "10"], hwnd=h.hwnd)
                self.assertEqual(res_tampered["status"], "SKILL_TAMPERED")
                d_tampered_hook = _eval_hook(f'cu skill run send_transfer_skill --args \'["Zoe","10"]\' --state-dir "{state_dir}"', ROOT_DIR, state_dir)
                self.assertEqual(d_tampered_hook["decision"], "deny")
                self.assertIn("SKILL_TAMPERED", d_tampered_hook["reason"])
            finally:
                h.stop()

    def test_browser_adapter_replay_with_mock_ipc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            req_dir = state_dir / "browser_ipc" / "requests"
            resp_dir = state_dir / "browser_ipc" / "responses"
            req_dir.mkdir(parents=True, exist_ok=True)
            resp_dir.mkdir(parents=True, exist_ok=True)

            tr1 = {
                "traceId": "br_1",
                "targetWindow": {"source": "browser", "processName": "chrome.exe", "title": "Portal", "origin": "https://app.example.com"},
                "steps": [
                    {
                        "stepIndex": 0,
                        "source": "browser",
                        "action": "set_value",
                        "val": "report_q1",
                        "policyLevel": "L1",
                        "locator": {"automationId": "queryInput", "controlType": "Edit", "name": "Search", "className": "input", "relX": 0.4, "relY": 0.2, "backendDOMNodeId": 101, "expectedOrigin": "https://app.example.com"},
                        "postValue": "report_q1",
                        "postTextChanges": [],
                    },
                    {
                        "stepIndex": 1,
                        "source": "browser",
                        "action": "invoke",
                        "val": None,
                        "policyLevel": "L1",
                        "locator": {"automationId": "searchBtn", "controlType": "Button", "name": "Find", "className": "button", "relX": 0.6, "relY": 0.2, "backendDOMNodeId": 102, "expectedOrigin": "https://app.example.com"},
                        "postValue": None,
                        "postTextChanges": [{"automationId": "resultHeader", "controlType": "Text", "name": "Results for report_q1", "valuePreview": ""}],
                    },
                ],
            }
            tr2 = json.loads(json.dumps(tr1))
            tr2["traceId"] = "br_2"
            tr2["steps"][0]["val"] = "report_q2"
            tr2["steps"][0]["postValue"] = "report_q2"
            tr2["steps"][1]["postTextChanges"][0]["name"] = "Results for report_q2"

            skill = compile_skill_from_traces("browser_search", [tr1, tr2])
            SkillStore(state_dir).save(skill)

            stop_evt = threading.Event()

            def mock_ext_host() -> None:
                while not stop_evt.is_set():
                    for f in req_dir.glob("*.json"):
                        env = json.loads(f.read_text(encoding="utf-8-sig"))
                        f.unlink()
                        p = json.loads(env["payloadJson"])
                        if p["action"] == "set_value":
                            post_snap = {
                                "window": {"source": "browser", "origin": "https://app.example.com", "title": "Portal"},
                                "treeHash": "h1",
                                "elements": [{"automationId": "queryInput", "controlType": "Edit", "name": "Search", "valuePreview": p["value"]}],
                            }
                        else:
                            post_snap = {
                                "window": {"source": "browser", "origin": "https://app.example.com", "title": "Portal"},
                                "treeHash": "h2",
                                "elements": [{"automationId": "resultHeader", "controlType": "Text", "name": "Results for budget_2027", "valuePreview": ""}],
                            }
                        resp_out = {"id": env["id"], "ok": True, "resultJson": json.dumps({"ok": True, "status": "CHANGED", "preHash": "h0", "elapsedMs": 12.0, "postSnapshot": post_snap})}
                        (resp_dir / f"{env['id']}.json").write_text(json.dumps(resp_out), encoding="utf-8")
                    time.sleep(0.01)

            t = threading.Thread(target=mock_ext_host, daemon=True)
            t.start()
            try:
                res = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="browser_search",
                    args=["budget_2027"],
                    hwnd="tab:7",
                    browser_ipc_caller=cu._try_browser_ipc,
                )
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["llmTokens"], 0)
                self.assertTrue(res["steps"][1]["postconditionPassed"])
            finally:
                stop_evt.set()
                t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
