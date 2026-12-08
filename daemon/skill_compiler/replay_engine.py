"""Fast Deterministic Skill Replay Engine (<100ms/step, 0 LLM tokens)."""

import json
from pathlib import Path
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Union

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from audit_worm import WormAuditLog
from daemon.pip_isolation import validate_pip_window_py
from daemon.tier1_browser.human_takeover import get_paused_for_human
from policy import classify_action, is_l3_window

from .compiler import SkillStore, SkillTamperedError
from .postconditions import (
    evaluate_postcondition_py,
    normalize_slot_args,
    substitute_slots,
    validate_required_slots,
)
from .self_healer import MAX_HEALS_PER_RUN, attempt_heal


def _resolve_desktop_window_info(
    state_dir: Path,
    target_window: Dict[str, Any],
    hwnd: Optional[str],
    app: Optional[str],
    ipc_caller: Optional[Callable],
    engine_caller: Optional[Callable],
) -> tuple[Optional[Dict[str, Any]], Optional[str]]:
    wins: Optional[List[Dict[str, Any]]] = None
    if ipc_caller is not None:
        ipc = ipc_caller(state_dir, "list-windows", {})
        if ipc and ipc.get("ok") and ipc.get("resultJson"):
            wins = json.loads(ipc["resultJson"])
    if wins is None and engine_caller is not None:
        raw = engine_caller(["list-windows"])
        if isinstance(raw, list):
            wins = raw

    if not isinstance(wins, list):
        return None, "Unable to enumerate visible windows."

    if hwnd:
        want = hwnd.strip().lower()
        for w in wins:
            if str(w.get("hwnd") or "").strip().lower() == want:
                return w, None
        return {"hwnd": hwnd, "pid": 0, "processName": target_window.get("processName", ""), "title": target_window.get("title", "")}, None

    filter_app = (app or target_window.get("processName") or "").strip().lower()
    filter_title = (target_window.get("title") or "").strip().lower()
    for w in wins:
        proc = str(w.get("processName") or "").lower()
        title = str(w.get("title") or "").lower()
        if filter_app and (filter_app in proc or filter_app in title):
            if not filter_title or filter_title in title or app:
                return w, None
    for w in wins:
        title = str(w.get("title") or "").lower()
        if filter_title and filter_title in title:
            return w, None

    return None, f"No visible window matching app='{app or filter_app}' title='{filter_title}'."


def _dispatch_uia_replay_step(
    state_dir: Path,
    hwnd: str,
    pid: int,
    locator: Dict[str, Any],
    action: str,
    val: Optional[str],
    postcondition: Optional[Dict[str, Any]],
    approved: bool,
    require_fg: bool,
    ipc_caller: Optional[Callable],
    engine_caller: Optional[Callable],
) -> Dict[str, Any]:
    # file_exists postcondition is evaluated in Python; pass None for C# native wait.
    native_pc = postcondition
    if isinstance(postcondition, dict) and str(postcondition.get("kind") or "").lower() == "file_exists":
        native_pc = None

    payload = {
        "hwnd": hwnd,
        "expectedPid": int(pid or 0),
        "locator": {
            "automationId": locator.get("automationId", ""),
            "controlType": locator.get("controlType", ""),
            "name": locator.get("name", ""),
            "className": locator.get("className", ""),
            "relX": float(locator.get("relX", -1.0)),
            "relY": float(locator.get("relY", -1.0)),
            "patchHash": locator.get("patchHash"),
        },
        "action": "invoke" if action == "click" else action,
        "value": val,
        "postcondition": native_pc,
        "requireForeground": bool(require_fg),
        "stateDir": str(state_dir),
        "approved": bool(approved),
    }

    if ipc_caller is not None:
        ipc = ipc_caller(state_dir, "replay_step", payload)
        if ipc and ipc.get("resultJson") and ipc["resultJson"] != "{}":
            return json.loads(ipc["resultJson"])
        if ipc:
            return {
                "ok": bool(ipc.get("ok")),
                "status": "IPC_ERROR",
                "matchedStrategy": "none",
                "postconditionPassed": False,
                "elapsedMs": 0.0,
                "detail": ipc.get("error") or "IPC replay_step failed.",
            }

    if engine_caller is not None:
        req_file = state_dir / "last_replay_step_req.json"
        req_file.write_text(json.dumps(payload), encoding="utf-8")
        res = engine_caller(["replay-step", "--request-json", str(req_file)])
        if isinstance(res, dict):
            return res

    return {
        "ok": False,
        "status": "ENGINE_UNAVAILABLE",
        "matchedStrategy": "none",
        "postconditionPassed": False,
        "elapsedMs": 0.0,
        "detail": "CuEngine IPC and binary unavailable.",
    }


def _resolve_vision_bounds(
    locator: Dict[str, Any],
    win_info: Dict[str, Any],
) -> Dict[str, float]:
    wb = win_info.get("bounds") or {}
    wx = float(wb.get("x") or 0.0)
    wy = float(wb.get("y") or 0.0)
    ww = max(1.0, float(wb.get("w") or 640.0))
    wh = max(1.0, float(wb.get("h") or 440.0))
    rx = float(locator.get("relX", 0.2))
    ry = float(locator.get("relY", 0.2))
    cx = wx + rx * ww
    cy = wy + ry * wh
    return {"x": round(cx - 40.0, 1), "y": round(cy - 15.0, 1), "w": 80.0, "h": 30.0}


def run_compiled_skill(
    state_dir: Path,
    skill_id: str,
    args: Optional[Union[List[Any], Dict[str, Any]]] = None,
    hwnd: Optional[str] = None,
    app: Optional[str] = None,
    approved: bool = False,
    require_fg: bool = False,
    ipc_caller: Optional[Callable] = None,
    browser_ipc_caller: Optional[Callable] = None,
    engine_caller: Optional[Callable] = None,
    audit: Optional[WormAuditLog] = None,
    vision_fuse_fn: Optional[Callable] = None,
) -> Dict[str, Any]:
    """Replay a signed compiled skill deterministically at <100ms/step and 0 LLM tokens."""
    t_run_start = time.perf_counter()
    state_dir = Path(state_dir)
    audit_log = audit or WormAuditLog(state_dir)

    # 1. Kill-Switch and PAUSED_FOR_HUMAN checks
    if (state_dir / "KILL_SWITCH").exists():
        return {"ok": False, "status": "KILLED_BY_USER", "detail": "KILL_SWITCH file is active.", "llmTokens": 0}
    paused = get_paused_for_human(state_dir)
    if paused is not None:
        return {
            "ok": False,
            "status": "PAUSED_FOR_HUMAN",
            "reason_code": paused.get("reason_code", "HUMAN_REQUIRED"),
            "detail": paused.get("detail", "Complete human step and run 'cu resume'."),
            "llmTokens": 0,
        }

    # 2. Load and verify HMAC-signed skill
    store = SkillStore(state_dir)
    try:
        skill = store.load(skill_id, verify_hmac=True)
    except SkillTamperedError as exc:
        audit_log.append("L3", "skill_replay", skill_id, "skill_run", "SKILL_TAMPERED", {"detail": exc.detail})
        return {"ok": False, "status": "SKILL_TAMPERED", "detail": exc.detail, "llmTokens": 0}
    except (FileNotFoundError, ValueError) as exc:
        return {"ok": False, "status": "SKILL_NOT_FOUND", "detail": str(exc), "llmTokens": 0}

    # 3. Validate & L3-screen arguments
    arg_map, arg_err = normalize_slot_args(args)
    if arg_err is not None or arg_map is None:
        if arg_err and arg_err.get("status") == "DENIED_L3":
            audit_log.append("L3", "skill_replay", skill_id, "skill_run", "DENIED_L3", {"detail": arg_err["detail"]})
        return {**(arg_err or {"ok": False, "status": "INVALID_ARGS"}), "llmTokens": 0}

    req_err = validate_required_slots(skill.get("inputSchema"), arg_map)
    if req_err is not None:
        return {**req_err, "llmTokens": 0}

    target_win_meta = skill.get("targetWindow") or {}
    if is_l3_window(target_win_meta):
        audit_log.append("L3", "skill_replay", skill_id, "skill_run", "DENIED_L3", {"detail": "L3 targetWindow"})
        return {"ok": False, "status": "DENIED_L3", "detail": "L3_SENSITIVE_WINDOW cannot be replayed.", "llmTokens": 0}

    steps: List[Dict[str, Any]] = list(skill.get("steps") or [])
    if not steps:
        return {"ok": False, "status": "INVALID_SKILL", "detail": "Skill contains zero steps.", "llmTokens": 0}

    # 4. Pre-substitute arguments and run upfront L2 / L3 policy gate across all steps
    prepared_steps: List[Dict[str, Any]] = []
    requires_l2 = bool(skill.get("requiresApproval", False))
    for st in steps:
        val_resolved, val_err = substitute_slots(st.get("valTemplate"), arg_map)
        if val_err is not None:
            if val_err.get("status") == "DENIED_L3":
                audit_log.append("L3", "skill_replay", skill_id, "skill_run", "DENIED_L3", {"step": st.get("stepIndex")})
            return {**val_err, "llmTokens": 0}

        pc_raw = st.get("postcondition")
        pc_resolved = dict(pc_raw) if isinstance(pc_raw, dict) else None
        if pc_resolved is not None and pc_resolved.get("expected") is not None:
            exp_res, exp_err = substitute_slots(str(pc_resolved["expected"]), arg_map)
            if exp_err is not None:
                if exp_err.get("status") == "DENIED_L3":
                    audit_log.append("L3", "skill_replay", skill_id, "skill_run", "DENIED_L3", {"step": st.get("stepIndex")})
                return {**exp_err, "llmTokens": 0}
            pc_resolved["expected"] = exp_res

        loc = dict(st.get("locator") or {})
        st_act = str(st.get("action") or "")
        st_cmd = str(val_resolved or "") if st_act.lower() in {"press_key", "hotkey", "type_text", "key"} else f"{st_act} {val_resolved or ''}"
        lvl, reason = classify_action(target_win_meta, loc, st_act, st_cmd)
        if st.get("policyLevel") == "L3" or lvl == "L3":
            audit_log.append("L3", "skill_replay", skill_id, "skill_run", "DENIED_L3", {"reason": reason})
            return {"ok": False, "status": "DENIED_L3", "detail": reason, "llmTokens": 0}
        if st.get("policyLevel") == "L2" or lvl == "L2":
            requires_l2 = True

        prepared_steps.append({
            **st,
            "_valResolved": val_resolved,
            "_pcResolved": pc_resolved,
        })

    if requires_l2 and not approved:
        audit_log.append("L2", "skill_replay", skill_id, "skill_run", "HALTED_L2_CONFIRM_REQUIRED", {})
        return {
            "ok": False,
            "status": "HALTED_L2_CONFIRM_REQUIRED",
            "detail": f"Compiled skill '{skill_id}' includes L2 commit actions and requires --approved confirmation.",
            "llmTokens": 0,
        }

    # 5. Resolve live target desktop window once if any step is UIA or Vision
    needs_desktop = any(st.get("source") in {"uia", "vision"} for st in prepared_steps)
    win_info: Dict[str, Any] = dict(target_win_meta)
    resolved_hwnd = hwnd or ""
    resolved_pid = 0
    if needs_desktop:
        desktop_win, win_err = _resolve_desktop_window_info(
            state_dir, target_win_meta, hwnd, app, ipc_caller, engine_caller
        )
        if win_err or desktop_win is None:
            return {"ok": False, "status": "WINDOW_NOT_FOUND", "detail": win_err or "Target window not found.", "llmTokens": 0}
        if is_l3_window(desktop_win):
            audit_log.append("L3", "skill_replay", skill_id, "skill_run", "DENIED_L3", {"detail": "Live L3 window"})
            return {"ok": False, "status": "DENIED_L3", "detail": "Target live window is L3 sensitive.", "llmTokens": 0}
        pip_ok, pip_status, pip_detail = validate_pip_window_py(state_dir, desktop_win.get("hwnd"), desktop_win.get("pid"))
        if not pip_ok:
            audit_log.append("L2", "skill_replay", skill_id, "skill_run", pip_status, {"detail": pip_detail})
            return {"ok": False, "status": pip_status, "detail": pip_detail, "llmTokens": 0}
        win_info = desktop_win
        resolved_hwnd = str(desktop_win.get("hwnd") or "")
        resolved_pid = int(desktop_win.get("pid") or 0)

    # 6. Execute steps deterministically with bounded self-healing
    step_results: List[Dict[str, Any]] = []
    staged_locator_updates: Dict[int, Dict[str, Any]] = {}
    heals_this_run = 0
    last_post_snap: Optional[Dict[str, Any]] = None
    last_pre_hash = ""
    overall_ok = True
    fail_status = "OK"
    fail_detail = ""

    for st in prepared_steps:
        idx = int(st.get("stepIndex", len(step_results)))
        source = str(st.get("source") or "uia").lower()
        action = str(st.get("action") or "invoke")
        val_res = st["_valResolved"]
        pc_res = st["_pcResolved"]
        loc = dict(st.get("locator") or {})

        if source == "uia":
            is_win_key = (
                action.lower() in {"press_key", "hotkey", "type_text", "key"}
                and str(loc.get("controlType") or "").lower() == "window"
                and not str(loc.get("automationId") or "").strip()
            )
            if is_win_key:
                t_key = time.perf_counter()
                pre_hash = ""
                if (
                    isinstance(pc_res, dict)
                    and str(pc_res.get("kind") or "").lower() == "tree_hash_changed"
                    and not str(pc_res.get("expected") or "").strip()
                ):
                    if ipc_caller is not None:
                        s_ipc = ipc_caller(state_dir, "snapshot", {"hwnd": resolved_hwnd})
                        if s_ipc and s_ipc.get("ok") and s_ipc.get("resultJson"):
                            pre_hash = str(json.loads(s_ipc["resultJson"]).get("treeHash") or "")
                kreq = {
                    "hwnd": resolved_hwnd,
                    "expectedPid": resolved_pid,
                    "mode": action,
                    "keysOrText": str(val_res or ""),
                    "repeat": 1,
                    "intervalMs": 15,
                    "requireForeground": bool(require_fg),
                    "allowActivate": not bool(require_fg),
                    "stateDir": str(state_dir),
                    "settleTimeoutMs": 0,
                    "approved": bool(approved),
                }
                ipc = ipc_caller(state_dir, "key_act", kreq) if ipc_caller else None
                if ipc and ipc.get("resultJson") and ipc["resultJson"] != "{}":
                    kres = json.loads(ipc["resultJson"])
                elif ipc:
                    kres = {"ok": bool(ipc.get("ok")), "status": ipc.get("status", "IPC_ERROR"), "detail": ipc.get("error")}
                else:
                    req_file = state_dir / "last_key_replay_req.json"
                    req_file.write_text(json.dumps(kreq), encoding="utf-8")
                    kres = engine_caller(["key-act", "--request-json", str(req_file)]) if engine_caller else {"ok": False, "status": "ENGINE_UNAVAILABLE"}

                pc_ok = True
                pc_detail = ""
                if kres.get("ok") and isinstance(pc_res, dict):
                    if str(pc_res.get("kind") or "").lower() == "file_exists":
                        pc_ok, pc_detail = evaluate_postcondition_py(pc_res, None)
                    elif ipc_caller is not None:
                        vipc = ipc_caller(state_dir, "verify_postcondition", {"hwnd": resolved_hwnd, "postcondition": pc_res, "preHash": pre_hash, "stateDir": str(state_dir)})
                        vp_data = json.loads(vipc["resultJson"]) if (vipc and vipc.get("resultJson")) else {"ok": False, "detail": "verify_postcondition failed"}
                        pc_ok, pc_detail = bool(vp_data.get("ok")), str(vp_data.get("detail") or "")
                    elif engine_caller is not None:
                        vp_file = state_dir / "last_verify_pc_req.json"
                        vp_file.write_text(json.dumps({"hwnd": resolved_hwnd, "postcondition": pc_res, "preHash": pre_hash, "stateDir": str(state_dir)}), encoding="utf-8")
                        vp_data = engine_caller(["verify-postcondition", "--request-json", str(vp_file)])
                        pc_ok = bool(isinstance(vp_data, dict) and vp_data.get("ok"))
                        pc_detail = str((vp_data or {}).get("detail") or "")

                el_ms = round((time.perf_counter() - t_key) * 1000.0, 2)
                if not kres.get("ok"):
                    overall_ok = False
                    fail_status = str(kres.get("status") or "KEY_REPLAY_FAILED")
                    fail_detail = str(kres.get("detail") or "")
                    step_results.append({**kres, "stepIndex": idx, "elapsedMs": kres.get("elapsedMs") or el_ms, "postconditionPassed": False, "healed": False})
                    break
                if not pc_ok:
                    overall_ok = False
                    fail_status = "DENIED_L3" if pc_detail.startswith("DENIED_L3") else "POSTCONDITION_FAILED"
                    fail_detail = pc_detail
                    step_results.append({**kres, "stepIndex": idx, "ok": False, "status": fail_status, "elapsedMs": el_ms, "postconditionPassed": False, "detail": pc_detail, "healed": False})
                    break
                step_results.append({**kres, "stepIndex": idx, "elapsedMs": kres.get("elapsedMs") or el_ms, "postconditionPassed": True, "healed": False})
                continue

            res = _dispatch_uia_replay_step(
                state_dir, resolved_hwnd, resolved_pid, loc, action, val_res,
                pc_res, approved, require_fg, ipc_caller, engine_caller,
            )

            # Bounded self-healing trigger on LOCATOR_NOT_FOUND
            if not res.get("ok") and res.get("status") == "LOCATOR_NOT_FOUND":
                if heals_this_run >= MAX_HEALS_PER_RUN:
                    overall_ok = False
                    fail_status = "HEAL_LIMIT_EXCEEDED"
                    fail_detail = f"Max heals per run ({MAX_HEALS_PER_RUN}) reached before step {idx}."
                    step_results.append({"stepIndex": idx, "ok": False, "status": fail_status, "detail": fail_detail, "healed": False})
                    break

                heal = attempt_heal(state_dir, resolved_hwnd, win_info, st, val_res, ipc_caller, engine_caller)
                if not heal.get("healed"):
                    overall_ok = False
                    fail_status = str(heal.get("status") or "HEAL_FAILED")
                    fail_detail = str(heal.get("detail") or "Self-healing failed.")
                    audit_log.append(
                        "L2" if fail_status == "HEAL_REQUIRES_HUMAN_L2" else "L1",
                        "skill_replay",
                        skill_id,
                        "heal",
                        fail_status,
                        {"step": idx, "detail": fail_detail},
                    )
                    step_results.append({"stepIndex": idx, "ok": False, "status": fail_status, "detail": fail_detail, "healed": False})
                    break

                new_loc = heal["newLocator"]
                old_auto_id = str(loc.get("automationId") or "")
                pc_for_retry = pc_res
                if (
                    isinstance(pc_res, dict)
                    and old_auto_id
                    and pc_res.get("automationId") == old_auto_id
                    and new_loc.get("automationId")
                ):
                    pc_for_retry = {**pc_res, "automationId": new_loc["automationId"]}

                retry_res = _dispatch_uia_replay_step(
                    state_dir, resolved_hwnd, resolved_pid, new_loc, action, val_res,
                    pc_for_retry, approved, require_fg, ipc_caller, engine_caller,
                )
                if retry_res.get("ok") and retry_res.get("postconditionPassed", False):
                    heals_this_run += 1
                    staged_locator_updates[idx] = {
                        "newLocator": new_loc,
                        "oldAutoId": old_auto_id,
                    }
                    audit_log.append(
                        "L1",
                        "skill_replay",
                        skill_id,
                        "heal",
                        "SKILL_SELF_HEALED",
                        {
                            "step": idx,
                            "oldAutoId": old_auto_id,
                            "newAutoId": new_loc.get("automationId", ""),
                            "score": heal.get("score"),
                        },
                    )
                    step_results.append({**retry_res, "stepIndex": idx, "healed": True, "healScore": heal.get("score")})
                    continue

                overall_ok = False
                fail_status = str(retry_res.get("status") or "POSTCONDITION_FAILED")
                fail_detail = str(retry_res.get("detail") or "Self-healed step failed verification.")
                step_results.append({**retry_res, "stepIndex": idx, "healed": False})
                break

            # Handle file_exists postcondition if attached to UIA step
            if res.get("ok") and isinstance(pc_res, dict) and str(pc_res.get("kind") or "").lower() == "file_exists":
                f_ok, f_detail = evaluate_postcondition_py(pc_res, None)
                if not f_ok:
                    overall_ok = False
                    fail_status = "DENIED_L3" if f_detail.startswith("DENIED_L3") else "POSTCONDITION_FAILED"
                    fail_detail = f_detail
                    step_results.append({**res, "stepIndex": idx, "ok": False, "status": fail_status, "postconditionPassed": False, "detail": f_detail, "healed": False})
                    break

            step_results.append({**res, "stepIndex": idx, "healed": False})
            if not res.get("ok"):
                overall_ok = False
                fail_status = str(res.get("status") or "REPLAY_FAILED")
                fail_detail = str(res.get("detail") or "")
                break

        elif source == "vision":
            t_vis = time.perf_counter()
            target_bounds = _resolve_vision_bounds(loc, win_info)
            vreq = {
                "hwnd": resolved_hwnd,
                "expectedPid": resolved_pid,
                "targetBounds": target_bounds,
                "expectedPatchHash": loc.get("patchHash", ""),
                "action": "invoke" if action == "click" else action,
                "value": val_res,
                "elementName": loc.get("name", ""),
                "requireForeground": require_fg,
                "stateDir": str(state_dir),
                "approved": bool(approved),
            }
            ipc = ipc_caller(state_dir, "vision_act", vreq) if ipc_caller else None
            if ipc and ipc.get("resultJson") and ipc["resultJson"] != "{}":
                vres = json.loads(ipc["resultJson"])
            elif ipc:
                vres = {"ok": bool(ipc.get("ok")), "status": ipc.get("status", "IPC_ERROR"), "detail": ipc.get("error")}
            else:
                req_file = state_dir / "last_vision_replay_req.json"
                req_file.write_text(json.dumps(vreq), encoding="utf-8")
                vres = engine_caller(["vision-act", "--request-json", str(req_file)]) if engine_caller else {"ok": False, "status": "ENGINE_UNAVAILABLE"}

            healed_flag = False
            if not vres.get("ok") and vres.get("status") in {"TOCTOU_VISUAL_DRIFTED", "TOCTOU_ELEMENT_DRIFTED"}:
                if heals_this_run >= MAX_HEALS_PER_RUN:
                    overall_ok = False
                    fail_status = "HEAL_LIMIT_EXCEEDED"
                    fail_detail = f"Max heals per run ({MAX_HEALS_PER_RUN}) reached before vision step {idx}."
                    step_results.append({"stepIndex": idx, "ok": False, "status": fail_status, "detail": fail_detail, "healed": False})
                    break
                vsnap = vision_fuse_fn(state_dir, resolved_hwnd) if vision_fuse_fn else None
                heal = attempt_heal(state_dir, resolved_hwnd, win_info, st, val_res, ipc_caller, engine_caller, vision_snap_override=vsnap)
                if not heal.get("healed"):
                    overall_ok = False
                    fail_status = str(heal.get("status") or "HEAL_FAILED")
                    fail_detail = str(heal.get("detail") or "")
                    step_results.append({"stepIndex": idx, "ok": False, "status": fail_status, "detail": fail_detail, "healed": False})
                    break
                new_loc = heal["newLocator"]
                me_bounds = (heal.get("matchedElement") or {}).get("bounds") or _resolve_vision_bounds(new_loc, win_info)
                vreq["targetBounds"] = me_bounds
                vreq["expectedPatchHash"] = new_loc.get("patchHash", "")
                ipc2 = ipc_caller(state_dir, "vision_act", vreq) if ipc_caller else None
                vres = json.loads(ipc2["resultJson"]) if (ipc2 and ipc2.get("resultJson")) else vres
                if vres.get("ok"):
                    heals_this_run += 1
                    healed_flag = True
                    staged_locator_updates[idx] = {
                        "newLocator": new_loc,
                        "oldAutoId": str(loc.get("automationId") or ""),
                    }
                    audit_log.append("L1", "skill_replay", skill_id, "heal", "SKILL_SELF_HEALED", {"step": idx, "source": "vision"})

            if vres.get("ok") and isinstance(pc_res, dict):
                if str(pc_res.get("kind") or "").lower() == "file_exists":
                    pc_ok, pc_detail = evaluate_postcondition_py(pc_res, None)
                elif ipc_caller is not None:
                    vipc = ipc_caller(state_dir, "verify_postcondition", {"hwnd": resolved_hwnd, "postcondition": pc_res, "preHash": vres.get("preHash", ""), "stateDir": str(state_dir)})
                    vp_data = json.loads(vipc["resultJson"]) if (vipc and vipc.get("resultJson")) else {"ok": False, "detail": "verify_postcondition failed"}
                    pc_ok, pc_detail = bool(vp_data.get("ok")), str(vp_data.get("detail") or "")
                else:
                    pc_ok, pc_detail = True, "Postcondition skipped (no IPC)"
                if not pc_ok:
                    overall_ok = False
                    fail_status = "POSTCONDITION_FAILED"
                    fail_detail = pc_detail
                    step_results.append({**vres, "stepIndex": idx, "ok": False, "status": fail_status, "postconditionPassed": False, "detail": pc_detail, "healed": False})
                    break

            el_ms = round((time.perf_counter() - t_vis) * 1000.0, 2)
            step_results.append({**vres, "stepIndex": idx, "elapsedMs": vres.get("elapsedMs") or el_ms, "postconditionPassed": bool(vres.get("ok")), "healed": healed_flag})
            if not vres.get("ok"):
                overall_ok = False
                fail_status = str(vres.get("status") or "VISION_REPLAY_FAILED")
                fail_detail = str(vres.get("detail") or "")
                break

        elif source == "browser":
            t_br = time.perf_counter()
            if browser_ipc_caller is None:
                overall_ok = False
                fail_status = "BROWSER_BRIDGE_UNAVAILABLE"
                fail_detail = "Browser IPC caller not provided."
                step_results.append({"stepIndex": idx, "ok": False, "status": fail_status, "detail": fail_detail, "healed": False})
                break

            is_win_key = (
                action.lower() in {"press_key", "hotkey", "type_text", "key"}
                and (loc.get("backendDOMNodeId") is None)
            )
            if is_win_key:
                breq = {
                    "tabId": int(str(hwnd).split(":", 1)[1]) if (hwnd and str(hwnd).startswith("tab:")) else 0,
                    "expectedOrigin": loc.get("expectedOrigin") or target_win_meta.get("origin") or "",
                    "mode": action,
                    "keys": val_res,
                    "repeat": 1,
                    "approved": bool(approved),
                    "stateDir": str(state_dir),
                }
                bipc = browser_ipc_caller(state_dir, "browser_key", breq)
            else:
                breq = {
                    "tabId": int(str(hwnd).split(":", 1)[1]) if (hwnd and str(hwnd).startswith("tab:")) else 0,
                    "frameId": loc.get("frameId"),
                    "backendDOMNodeId": loc.get("backendDOMNodeId"),
                    "automationId": loc.get("automationId", ""),
                    "expectedOrigin": loc.get("expectedOrigin") or target_win_meta.get("origin") or "",
                    "expectedControlType": loc.get("controlType", ""),
                    "expectedName": loc.get("name", ""),
                    "action": "invoke" if action == "click" else action,
                    "value": val_res,
                    "approved": bool(approved),
                    "stateDir": str(state_dir),
                }
                bipc = browser_ipc_caller(state_dir, "browser_act", breq)
            if bipc and bipc.get("resultJson") and bipc["resultJson"] != "{}":
                bres = json.loads(bipc["resultJson"])
            elif bipc:
                bres = {"ok": bool(bipc.get("ok")), "status": bipc.get("status", "IPC_ERROR"), "detail": bipc.get("error")}
            else:
                bres = {"ok": False, "status": "BROWSER_BRIDGE_UNAVAILABLE", "detail": "Browser Native Messaging bridge not connected."}

            post_snap = bres.pop("postSnapshot", None)
            if isinstance(post_snap, dict):
                last_post_snap = post_snap
            if bres.get("preHash"):
                last_pre_hash = str(bres.get("preHash"))

            pc_ok = True
            pc_detail = ""
            if bres.get("ok") and isinstance(pc_res, dict):
                pc_ok, pc_detail = evaluate_postcondition_py(pc_res, last_post_snap, pre_hash=last_pre_hash)
                if not pc_ok:
                    overall_ok = False
                    fail_status = "DENIED_L3" if pc_detail.startswith("DENIED_L3") else "POSTCONDITION_FAILED"
                    fail_detail = pc_detail
                    step_results.append({**bres, "stepIndex": idx, "ok": False, "status": fail_status, "postconditionPassed": False, "detail": pc_detail, "healed": False})
                    break

            el_ms = round((time.perf_counter() - t_br) * 1000.0, 2)
            step_results.append({**bres, "stepIndex": idx, "elapsedMs": bres.get("elapsedMs") or el_ms, "postconditionPassed": pc_ok, "healed": False})
            if not bres.get("ok"):
                overall_ok = False
                fail_status = str(bres.get("status") or "BROWSER_REPLAY_FAILED")
                fail_detail = str(bres.get("detail") or "")
                break

        else:
            overall_ok = False
            fail_status = "UNSUPPORTED_SOURCE"
            fail_detail = f"Unsupported step source '{source}'."
            step_results.append({"stepIndex": idx, "ok": False, "status": fail_status, "detail": fail_detail, "healed": False})
            break

    # 7. Final postcondition verification (only if distinct from last already-passed step postcondition, or file_exists)
    final_pc = skill.get("finalPostcondition")
    if overall_ok and isinstance(final_pc, dict) and final_pc.get("kind"):
        fp_exp, fp_err = substitute_slots(final_pc.get("expected"), arg_map)
        if fp_err is not None:
            overall_ok = False
            fail_status = str(fp_err.get("status") or "POSTCONDITION_FAILED")
            fail_detail = str(fp_err.get("detail") or "")
        else:
            fp_check = {**final_pc, "expected": fp_exp}
            last_step_pc = prepared_steps[-1].get("_pcResolved")
            already_verified = bool(
                step_results
                and step_results[-1].get("postconditionPassed")
                and last_step_pc == fp_check
                and str(fp_check.get("kind") or "").lower() != "file_exists"
            )
            if not already_verified:
                f_kind = str(fp_check.get("kind") or "").lower()
                if f_kind == "file_exists" or (not needs_desktop):
                    f_ok, f_detail = evaluate_postcondition_py(fp_check, last_post_snap, pre_hash=last_pre_hash)
                    if not f_ok:
                        overall_ok = False
                        fail_status = "DENIED_L3" if f_detail.startswith("DENIED_L3") else "POSTCONDITION_FAILED"
                        fail_detail = f_detail
                elif ipc_caller is not None:
                    vipc = ipc_caller(state_dir, "verify_postcondition", {"hwnd": resolved_hwnd, "postcondition": fp_check, "preHash": last_pre_hash, "stateDir": str(state_dir)})
                    vp_data = json.loads(vipc["resultJson"]) if (vipc and vipc.get("resultJson")) else {"ok": False, "detail": "Final postcondition IPC error"}
                    if not vp_data.get("ok"):
                        overall_ok = False
                        fail_status = "POSTCONDITION_FAILED"
                        fail_detail = str(vp_data.get("detail") or "Final postcondition failed.")

    total_ms = round((time.perf_counter() - t_run_start) * 1000.0, 2)
    step_times = [float(s.get("elapsedMs") or 0.0) for s in step_results]
    avg_step_ms = round(sum(step_times) / max(1, len(step_times)), 2)

    # 8. Persist healed locators (+ bump version + re-sign HMAC) & stats
    stats = dict(skill.get("stats") or {})
    stats["runs"] = int(stats.get("runs", 0)) + 1
    stats["heals"] = int(stats.get("heals", 0)) + heals_this_run
    stats["avgStepMs"] = avg_step_ms
    skill["stats"] = stats

    if overall_ok and staged_locator_updates:
        for st_idx, upd in staged_locator_updates.items():
            new_loc = upd["newLocator"]
            old_id = upd["oldAutoId"]
            new_id = str(new_loc.get("automationId") or "")
            for sk_step in skill["steps"]:
                if int(sk_step.get("stepIndex", -1)) == st_idx:
                    sk_step["locator"] = new_loc
                    sk_pc = sk_step.get("postcondition")
                    if isinstance(sk_pc, dict) and old_id and new_id and sk_pc.get("automationId") == old_id:
                        sk_pc["automationId"] = new_id
            fpc = skill.get("finalPostcondition")
            if isinstance(fpc, dict) and old_id and new_id and fpc.get("automationId") == old_id and st_idx == len(skill["steps"]) - 1:
                fpc["automationId"] = new_id
        skill["version"] = int(skill.get("version", 1)) + 1
    store.save(skill)

    # 9. Audit summary to WORM SQLite
    final_status = "OK" if overall_ok else fail_status
    audit_log.append(
        "L2" if requires_l2 else "L1",
        "skill_replay",
        skill_id,
        "skill_run",
        "SKILL_REPLAY_OK" if overall_ok else final_status,
        {"version": skill["version"], "avgStepMs": avg_step_ms, "heals": heals_this_run, "detail": fail_detail},
    )

    return {
        "ok": overall_ok,
        "status": final_status,
        "detail": fail_detail if not overall_ok else f"Replayed '{skill_id}' v{skill['version']} ({len(step_results)} steps, avg {avg_step_ms}ms/step).",
        "skillId": skill["skillId"],
        "version": skill["version"],
        "llmTokens": 0,
        "stepCount": len(step_results),
        "healsPerformed": heals_this_run,
        "avgStepMs": avg_step_ms,
        "totalMs": total_ms,
        "steps": step_results,
    }
