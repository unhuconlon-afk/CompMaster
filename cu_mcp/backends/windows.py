"""Production Windows DesktopBackend delegating to CuEngine, CuWatchdog, Chrome MV3, SkillCompiler & PiP."""

from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import time
import webbrowser
from typing import Any, Callable, Dict, Optional, Tuple

from cu_mcp import lifecycle
from cu_mcp.paths import ROOT_DIR, ensure_sys_paths

ensure_sys_paths()

import cu  # noqa: E402
from audit_worm import WormAuditLog  # noqa: E402
from daemon.pip_isolation import pip_command  # noqa: E402
from daemon.skill_compiler import (  # noqa: E402
    SkillCompilationError,
    SkillStore,
    SkillTamperedError,
    TraceRecorder,
    compile_skill_from_traces,
    mine_compilable_skills,
    run_compiled_skill,
    validate_skill_id,
)
from daemon.tier1_browser.human_takeover import clear_paused_for_human, get_paused_for_human  # noqa: E402
from policy_profile import load_policy_profile, write_local_policy_profile  # noqa: E402
from token_telemetry import (  # noqa: E402
    compact_summary,
    render_dashboard_html,
    reset_metrics,
    summarize_metrics,
)


def _run_captured(fn: Callable[..., int], ns: argparse.Namespace) -> Dict[str, Any]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = fn(ns)
    out = buf.getvalue().strip()
    if out.startswith("<untrusted_ui"):
        return {"ok": rc == 0, "text": out}
    try:
        parsed = json.loads(out)
        if isinstance(parsed, dict):
            if "ok" not in parsed:
                parsed["ok"] = (rc == 0)
            return parsed
        return {"ok": rc == 0, "data": parsed}
    except Exception:
        return {"ok": rc == 0, "text": out}


class WindowsDesktopBackend:
    """Default Windows Local-First Hybrid Computer Use backend."""

    def __init__(
        self,
        root_dir: Path = ROOT_DIR,
        ensure_ready_fn: Optional[Callable[[bool], Tuple[Path, Optional[Dict[str, Any]]]]] = None,
    ) -> None:
        self.root_dir = root_dir
        self._custom_ensure_ready = ensure_ready_fn

    def ensure_ready(self, auto_start: bool = True) -> Tuple[Path, Optional[Dict[str, Any]]]:
        if self._custom_ensure_ready is not None:
            return self._custom_ensure_ready(auto_start)
        base_state = cu.get_state_dir()
        eff_state = lifecycle.resolve_active_state_dir(base_state, self.root_dir)
        os.environ["CU_STATE_DIR"] = str(eff_state)
        if not auto_start:
            return eff_state, None
        boot = lifecycle.ensure_desktop_daemon(eff_state, self.root_dir)
        if not boot.get("ok"):
            return eff_state, boot
        resolved = Path(boot.get("stateDir") or str(eff_state))
        os.environ["CU_STATE_DIR"] = str(resolved)
        return resolved, None

    @staticmethod
    def _attach_post_state(
        res: Any,
        state_dir: Path,
        return_state: bool = True,
        state_diff: bool = False,
        hwnd: Optional[str] = None,
        app: Optional[str] = None,
        wait_ms: int = 0,
        browser_tab_id: Optional[int] = None,
        use_latest_if_missing: bool = True,
    ) -> Any:
        if not return_state or not isinstance(res, dict) or not res.get("ok"):
            return res
        delay_ms = max(0, min(int(wait_ms or 0), 3000))
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)
        snap_text = cu.capture_post_action_state(
            state_dir=state_dir,
            hwnd=hwnd,
            app=app,
            diff_only=state_diff,
            browser_tab_id=browser_tab_id,
            use_latest_if_missing=use_latest_if_missing,
        )
        if not snap_text:
            return res
        compact_res = dict(res)
        compact_res.pop("postSnapshot", None)
        return json.dumps(compact_res, ensure_ascii=False) + "\n" + snap_text

    def status(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        auto_start = bool(args.get("auto_start", False))
        state_dir, boot_err = self.ensure_ready(auto_start)
        ping_res = lifecycle._ping_daemon(state_dir, timeout_s=0.45)
        profile = load_policy_profile(state_dir)
        kf = state_dir / "KILL_SWITCH"
        kill_info: Any = None
        if kf.exists():
            raw_k = kf.read_text(encoding="utf-8-sig").strip()
            try:
                kill_info = json.loads(raw_k)
            except Exception:
                kill_info = {"source": "legacy", "raw": raw_k}

        wd_pid_f = state_dir / "watchdog.pid"
        dm_pid_f = state_dir / "daemon.pid"
        live_leases = lifecycle.list_live_client_leases(state_dir, prune_dead=True)
        out = {
            "ok": boot_err is None,
            "stateDir": str(state_dir),
            "daemonRunning": ping_res is not None,
            "daemonInfo": ping_res,
            "policyProfile": profile,
            "watchdogPid": int(wd_pid_f.read_text(encoding="utf-8-sig").strip()) if wd_pid_f.exists() else None,
            "daemonPid": int(dm_pid_f.read_text(encoding="utf-8-sig").strip()) if dm_pid_f.exists() else None,
            "activeClients": len(live_leases),
            "clients": live_leases,
            "killSwitchActive": kf.exists(),
            "killSwitch": kill_info,
            "pausedForHuman": get_paused_for_human(state_dir),
            "tokenSummary": compact_summary(state_dir),
        }
        if boot_err:
            out["bootstrapError"] = boot_err
        return out, not out["ok"]

    def state(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        is_browser = bool(args.get("browser", False))
        if not is_browser:
            state_dir, boot_err = self.ensure_ready(True)
            if boot_err is not None:
                return boot_err, True
        else:
            state_dir, _ = self.ensure_ready(False)
            os.environ["CU_STATE_DIR"] = str(state_dir)

        ns = argparse.Namespace(
            app=args.get("app"),
            hwnd=args.get("hwnd"),
            browser=is_browser,
            tab_id=args.get("tab_id"),
            diff=bool(args.get("diff", False)),
            vision=bool(args.get("vision", False)),
            som=bool(args.get("som", False)),
            include_shell=bool(args.get("include_shell", False)),
            scope=str(args.get("scope") or "content"),
            query=args.get("query"),
            interactive_only=bool(args.get("interactive_only", False)),
            max_inline=int(args.get("max_inline", 80) or 80),
        )
        res = _run_captured(cu.cmd_state, ns)
        if "text" in res:
            return res["text"], not res.get("ok", True)
        return res, not res.get("ok", True)

    def act(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return boot_err, True
        audit = WormAuditLog(state_dir)
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = cu._execute_single_action(
                state_dir=state_dir,
                audit=audit,
                ref=str(args.get("ref") or ""),
                action=str(args.get("action") or ""),
                val=args.get("val"),
                approved=bool(args.get("approved", False)),
                require_fg=bool(args.get("require_foreground", False)),
            )
        ok = bool(res.get("ok", False))
        payload = self._attach_post_state(
            res,
            state_dir=state_dir,
            return_state=bool(args.get("return_state", True)),
            state_diff=bool(args.get("state_diff", False)),
        )
        return payload, not ok

    def mouse(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return boot_err, True
        audit = WormAuditLog(state_dir)
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = cu._execute_mouse_action(
                state_dir=state_dir,
                audit=audit,
                action=str(args.get("action") or "click"),
                x=int(args.get("x", 0)),
                y=int(args.get("y", 0)),
                end_x=int(args.get("end_x", 0)),
                end_y=int(args.get("end_y", 0)),
                delta=int(args.get("delta", -3)),
                horizontal=bool(args.get("horizontal", False)),
                steps=int(args.get("steps", 10)),
                hwnd=args.get("hwnd"),
                require_fg=bool(args.get("require_foreground", False)),
                approved=bool(args.get("approved", False)),
            )
        ok = bool(res.get("ok", False))
        payload = self._attach_post_state(
            res,
            state_dir=state_dir,
            return_state=bool(args.get("return_state", True)),
            state_diff=bool(args.get("state_diff", False)),
            hwnd=args.get("hwnd"),
        )
        return payload, not ok

    def key(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        is_browser = bool(args.get("browser", False))
        if not is_browser:
            state_dir, boot_err = self.ensure_ready(True)
            if boot_err is not None:
                return boot_err, True
        else:
            state_dir, _ = self.ensure_ready(False)
            os.environ["CU_STATE_DIR"] = str(state_dir)

        audit = WormAuditLog(state_dir)
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = cu._execute_key_action(
                state_dir=state_dir,
                audit=audit,
                keys_or_text=str(args.get("keys_or_text") or ""),
                mode=str(args.get("mode") or "hotkey"),
                hwnd=args.get("hwnd"),
                app=args.get("app"),
                browser=is_browser,
                tab_id=args.get("tab_id"),
                repeat=int(args.get("repeat", 1)),
                interval_ms=int(args.get("interval_ms", 15)),
                require_fg=bool(args.get("require_foreground", False)),
                allow_activate=not bool(args.get("no_activate", False)),
                approved=bool(args.get("approved", False)),
                allow_global=bool(args.get("global_hotkey", False)),
            )
        ok = bool(res.get("ok", False))
        payload = self._attach_post_state(
            res,
            state_dir=state_dir,
            return_state=bool(args.get("return_state", True)),
            state_diff=bool(args.get("state_diff", False)),
            hwnd=args.get("hwnd"),
            app=args.get("app"),
            browser_tab_id=args.get("tab_id") if is_browser else None,
        )
        return payload, not ok

    def launch(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return boot_err, True
        audit = WormAuditLog(state_dir)
        target = str(args.get("target") or "")
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = cu._execute_launch_action(
                state_dir=state_dir,
                audit=audit,
                target=target,
                args_str=args.get("args"),
                working_dir=args.get("working_dir"),
                approved=bool(args.get("approved", False)),
            )
        ok = bool(res.get("ok", False))
        wait_ms = int(args.get("wait_ms", 600) if "wait_ms" in args else 600)
        payload = self._attach_post_state(
            res,
            state_dir=state_dir,
            return_state=bool(args.get("return_state", True)),
            state_diff=bool(args.get("state_diff", False)),
            wait_ms=wait_ms,
            use_latest_if_missing=False,
        )
        return payload, not ok

    def batch(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return boot_err, True
        actions = args.get("actions")
        if not isinstance(actions, list) or not actions:
            return {"ok": False, "status": "INVALID_BATCH", "detail": "'actions' must be a non-empty list."}, True
        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
            tf.write(json.dumps(actions, ensure_ascii=False))
            tmp_path = Path(tf.name)
        try:
            ns = argparse.Namespace(file=str(tmp_path), approved=bool(args.get("approved", False)))
            res = _run_captured(cu.cmd_batch, ns)
            ok = bool(res.get("ok", False))
            payload = self._attach_post_state(
                res,
                state_dir=state_dir,
                return_state=bool(args.get("return_state", True)),
                state_diff=bool(args.get("state_diff", False)),
            )
            return payload, not ok
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def crop(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        _, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return boot_err, True
        ns = argparse.Namespace(
            ref=args.get("ref"),
            rect=args.get("rect"),
            pad=int(args.get("pad", 24)),
            max_dim=int(args.get("max_dim", 1024)),
            out=args.get("out"),
            hwnd=args.get("hwnd"),
            app=args.get("app"),
        )
        res = _run_captured(cu.cmd_crop, ns)
        return res, not res.get("ok", False)

    def skill(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        sub = str(args.get("action") or "list").strip().lower()
        if sub == "run":
            state_dir, boot_err = self.ensure_ready(True)
            if boot_err is not None:
                return boot_err, True
        else:
            state_dir, _ = self.ensure_ready(False)

        audit = WormAuditLog(state_dir)
        store = SkillStore(state_dir)

        if sub == "list":
            return {"ok": True, "skills": store.list_skills()}, False

        if sub == "show":
            sid = str(args.get("skill_id") or "")
            try:
                sk = store.load_skill(sid, verify_hmac=True)
                return {"ok": True, "skill": sk}, False
            except (ValueError, SkillTamperedError, FileNotFoundError) as exc:
                return {"ok": False, "status": "SKILL_ERROR", "detail": str(exc)}, True

        if sub == "mine":
            return mine_compilable_skills(state_dir, min_runs=int(args.get("min_runs", 2))), False

        if sub == "compile":
            trace_ids = args.get("trace_ids")
            if isinstance(trace_ids, str):
                trace_ids = [t.strip() for t in trace_ids.split(",") if t.strip()]
            try:
                sk = compile_skill_from_traces(
                    state_dir=state_dir,
                    name=args.get("name"),
                    trace_ids=trace_ids,
                    description=str(args.get("desc") or ""),
                )
                audit.append("L1", "cu_mcp", f"skill:{sk['skillId']}", "compile", "COMPILED", {"steps": len(sk["steps"])})
                return {"ok": True, "status": "COMPILED", "skill": sk}, False
            except (SkillCompilationError, ValueError) as exc:
                return {"ok": False, "status": "COMPILE_FAILED", "detail": str(exc)}, True

        if sub == "run":
            sid = str(args.get("skill_id") or "")
            parsed_args = args.get("args") if args.get("args") is not None else []
            buf = io.StringIO()
            with redirect_stdout(buf):
                res = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id=sid,
                    args=parsed_args,
                    hwnd=args.get("hwnd"),
                    app=args.get("app"),
                    approved=bool(args.get("approved", False)),
                    require_fg=bool(args.get("require_foreground", False)),
                    ipc_caller=cu._try_ipc,
                    browser_ipc_caller=cu._try_browser_ipc,
                    engine_caller=cu._run_engine,
                    audit=audit,
                    vision_fuse_fn=cu._vision_heal_snapshot,
                )
            return res, not res.get("ok", False)

        if sub == "delete":
            sid = str(args.get("skill_id") or "")
            try:
                validate_skill_id(sid)
                deleted = store.delete_skill(sid)
                audit.append("L1", "cu_mcp", f"skill:{sid}", "delete", "DELETED" if deleted else "NOT_FOUND", {})
                return {"ok": deleted, "status": "DELETED" if deleted else "NOT_FOUND"}, False
            except ValueError as exc:
                return {"ok": False, "status": "INVALID_SKILL_ID", "detail": str(exc)}, True

        if sub == "trace_start":
            rec = TraceRecorder(state_dir)
            meta = rec.start_session(name=str(args.get("name") or ""))
            return {"ok": True, "status": "TRACE_STARTED", **meta}, False

        if sub == "trace_end":
            rec = TraceRecorder(state_dir)
            meta = rec.end_session()
            return {"ok": True, "status": "TRACE_ENDED", **(meta or {"traceId": None})}, False

        return {"ok": False, "status": "UNKNOWN_SKILL_CMD", "detail": sub}, True

    def pip(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return boot_err, True
        audit = WormAuditLog(state_dir)
        sub = str(args.get("action") or "status").strip().lower()
        raw_a = args.get("args")
        launch_args = [str(x) for x in raw_a] if isinstance(raw_a, list) else []
        res = pip_command(
            state_dir=state_dir,
            action=sub,
            hwnd=args.get("hwnd"),
            app=args.get("app"),
            executable=args.get("exe"),
            args=launch_args,
            mode=args.get("mode"),
            kill_apps=bool(args.get("kill_apps", False)),
            ipc_caller=cu._try_ipc,
            engine_caller=cu._run_engine,
        )
        audit.append("L1", "cu_mcp", "pip", f"pip_{sub}", res.get("status", "UNKNOWN"), {"detail": res.get("detail")})
        return res, not res.get("ok", False)

    def control(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, _ = self.ensure_ready(False)
        audit = WormAuditLog(state_dir)
        act = str(args.get("action") or "").strip().lower()
        approved = bool(args.get("approved", False))

        if act == "kill":
            payload = json.dumps({"source": "mcp", "reason": "USER_MCP_KILL", "ts": time.time()}, separators=(",", ":"))
            (state_dir / "KILL_SWITCH").write_text(payload, encoding="utf-8")
            audit.append("L1", "cu_mcp", "system", "kill", "KILL_SWITCH_ACTIVE", {})
            return {"ok": True, "status": "KILL_SWITCH_ACTIVE", "stateDir": str(state_dir)}, False

        if act in {"resume", "resume_kill"}:
            reset_kill = (act == "resume_kill") or bool(args.get("reset_kill", False))
            kf = state_dir / "KILL_SWITCH"
            if kf.exists():
                is_watchdog = False
                try:
                    kd = json.loads(kf.read_text(encoding="utf-8-sig"))
                    is_watchdog = isinstance(kd, dict) and kd.get("source") == "watchdog"
                except Exception:
                    is_watchdog = False

                if is_watchdog and (not reset_kill or not approved):
                    code = "WATCHDOG_LATCH_LOCKED" if not reset_kill else "HALTED_L2_CONFIRM_REQUIRED"
                    audit.append("L2", "cu_mcp", "system", act, code, {})
                    return {
                        "ok": False,
                        "status": code,
                        "detail": "Clearing an emergency Watchdog KILL_SWITCH latch requires explicit user confirmation (action='resume_kill', approved=true).",
                    }, True
                kf.unlink()

            clear_paused_for_human(state_dir)
            audit.append("L1", "cu_mcp", "system", act, "RESUMED", {"resetKill": reset_kill})
            return {"ok": True, "status": "RESUMED", "resetKill": reset_kill}, False

        if act == "set_profile":
            mode = str(args.get("mode") or "strict").strip().lower()
            if mode not in {"strict", "turbo", "unrestricted"}:
                mode = "strict"
            if mode in {"turbo", "unrestricted"} and not approved:
                audit.append("L2", "cu_mcp", "system", "set_profile", "HALTED_L2_CONFIRM_REQUIRED", {"mode": mode})
                return {
                    "ok": False,
                    "status": "HALTED_L2_CONFIRM_REQUIRED",
                    "detail": f"Switching policy profile to '{mode}' via MCP requires explicit user approval (approved=true) or direct switch in the Control Center / System Tray.",
                }, True
            auto_min: Optional[int] = None
            if mode == "unrestricted":
                raw_min = args.get("auto_revert_minutes", 30)
                auto_min = int(raw_min) if raw_min is not None and int(raw_min) > 0 else None
            revert_reboot = bool(args.get("revert_on_reboot", True))
            res = write_local_policy_profile(
                state_dir,
                mode,
                auto_revert_minutes=auto_min,
                revert_on_reboot=revert_reboot,
            )
            audit.append(
                "L2" if mode in {"turbo", "unrestricted"} else "L1",
                "cu_mcp",
                "system",
                "set_profile",
                res.get("status", "UNKNOWN"),
                {"mode": mode, "autoRevertMinutes": auto_min, "revertOnReboot": revert_reboot},
            )
            return res, not res.get("ok", False)

        if act == "elevate":
            if not approved:
                audit.append("L2", "cu_mcp", "system", "elevate", "HALTED_L2_CONFIRM_REQUIRED", {})
                return {
                    "ok": False,
                    "status": "HALTED_L2_CONFIRM_REQUIRED",
                    "detail": "1-click UAC elevation restarts CuEngine as an elevated uiAccess service so Admin apps (e.g. Task Manager) become interactive. Re-call with approved=true after user confirmation.",
                }, True
            mode = str(args.get("mode") or "unrestricted").strip().lower()
            lifecycle.shutdown_if_owned(force=True)
            res = lifecycle.trigger_uac_elevation(self.root_dir, profile=mode, state_dir=state_dir)
            audit.append("L2", "cu_mcp", "system", "elevate", res.get("status", "UNKNOWN"), {"profile": mode})
            return res, not res.get("ok", False)

        return {"ok": False, "status": "UNKNOWN_CONTROL_ACTION", "detail": act}, True

    def metrics(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, _ = self.ensure_ready(False)
        action = str(args.get("action") or "summary").strip().lower()
        limit = int(args.get("limit", 100) or 100)
        since_hours = float(args["since_hours"]) if args.get("since_hours") is not None else None

        if action == "reset":
            if not bool(args.get("approved", False)):
                return {
                    "ok": False,
                    "status": "HALTED_L2_CONFIRM_REQUIRED",
                    "detail": "Resetting token telemetry requires approved=true.",
                }, True
            return reset_metrics(state_dir), False

        if action == "dashboard":
            out_path = Path(str(args["out"])) if args.get("out") else None
            res = render_dashboard_html(state_dir, out_path=out_path, limit=limit, since_hours=since_hours)
            dash_path = Path(res["dashboardPath"])
            open_req = bool(args.get("open_browser", False))
            opened = False
            cc_meta = None
            if open_req and not lifecycle.is_tray_disabled():
                cc_meta = lifecycle.ensure_control_center_and_tray(
                    state_dir,
                    root_dir=self.root_dir,
                    open_browser=True,
                    start_tray=True,
                )
            if cc_meta and cc_meta.get("url"):
                res["controlCenterUrl"] = cc_meta["url"]
                opened = bool(cc_meta.get("openedInBrowser"))
            elif open_req:
                try:
                    opened = bool(webbrowser.open(dash_path.resolve().as_uri()))
                except Exception:
                    opened = False
            res["openedInBrowser"] = opened
            return res, not bool(res.get("ok", True))

        return summarize_metrics(state_dir, limit=limit, since_hours=since_hours), False
