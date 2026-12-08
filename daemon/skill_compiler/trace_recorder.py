"""Trace Recorder for verified UI/Browser/Vision executions."""

import json
from pathlib import Path
import secrets
import sys
import time
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from policy import is_l3_sensitive_text, is_l3_window, normalize_key_combo

MAX_TRACES_RETAINED = 200
AUTO_IDLE_SPLIT_SEC = 120.0


def _compute_rel_coords(el: Dict[str, Any], win: Dict[str, Any]) -> tuple[float, float]:
    eb = el.get("bounds") or {}
    wb = win.get("bounds") or {}
    if not isinstance(eb, dict) or not isinstance(wb, dict):
        return (-1.0, -1.0)
    win_w = float(wb.get("w") or 0.0)
    win_h = float(wb.get("h") or 0.0)
    if win_w <= 1.0 or win_h <= 1.0:
        return (-1.0, -1.0)
    cx = float(eb.get("x") or 0.0) + float(eb.get("w") or 0.0) * 0.5
    cy = float(eb.get("y") or 0.0) + float(eb.get("h") or 0.0) * 0.5
    rel_x = max(0.0, min(1.0, (cx - float(wb.get("x") or 0.0)) / win_w))
    rel_y = max(0.0, min(1.0, (cy - float(wb.get("y") or 0.0)) / win_h))
    return (round(rel_x, 4), round(rel_y, 4))


def _element_key(el: Dict[str, Any]) -> str:
    auto_id = str(el.get("automationId") or "").strip()
    ctype = str(el.get("controlType") or "").strip().lower()
    if auto_id:
        return f"id:{auto_id}:{ctype}"
    b = el.get("bounds") or {}
    if isinstance(b, dict):
        return f"pos:{ctype}:{int(b.get('x', 0))}:{int(b.get('y', 0))}"
    return f"name:{ctype}:{str(el.get('name') or '')}"


def _extract_post_text_changes(
    pre_snap: Dict[str, Any],
    post_snap: Optional[Dict[str, Any]],
) -> List[Dict[str, str]]:
    if not post_snap:
        return []
    pre_map: Dict[str, tuple[str, str]] = {}
    for pe in pre_snap.get("elements", []):
        pre_map[_element_key(pe)] = (str(pe.get("name") or ""), str(pe.get("valuePreview") or ""))

    changes: List[Dict[str, str]] = []
    for qe in post_snap.get("elements", []):
        ctype = str(qe.get("controlType") or "")
        is_text_like = ctype.lower() in {"text", "statusbar", "edit", "document", "visiontext"} or qe.get("source") == "vision"
        if not is_text_like:
            continue
        cur_name = str(qe.get("name") or "")
        cur_val = str(qe.get("valuePreview") or "")
        if not cur_name and not cur_val:
            continue
        prev = pre_map.get(_element_key(qe))
        if prev is None or prev != (cur_name, cur_val):
            changes.append({
                "automationId": str(qe.get("automationId") or ""),
                "controlType": ctype,
                "name": cur_name,
                "valuePreview": cur_val,
            })
    return changes


def _find_matching_post_element(
    target_el: Dict[str, Any],
    post_snap: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    if not post_snap:
        return None
    auto_id = str(target_el.get("automationId") or "")
    ctype = str(target_el.get("controlType") or "").lower()
    ref_id = str(target_el.get("refId") or "")
    for pe in post_snap.get("elements", []):
        if auto_id and str(pe.get("automationId") or "") == auto_id and str(pe.get("controlType") or "").lower() == ctype:
            return pe
    for pe in post_snap.get("elements", []):
        if ref_id and str(pe.get("refId") or "") == ref_id and str(pe.get("controlType") or "").lower() == ctype:
            return pe
    return None


class TraceRecorder:
    """Manages active trace sessions and completed trace JSONL storage."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.traces_dir = self.state_dir / "traces"
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        self.active_path = self.traces_dir / "active_trace.json"
        self.jsonl_path = self.traces_dir / "traces.jsonl"

    def _read_active(self) -> Optional[Dict[str, Any]]:
        if not self.active_path.exists():
            return None
        try:
            data = json.loads(self.active_path.read_text(encoding="utf-8-sig"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _write_active(self, session: Dict[str, Any]) -> None:
        tmp = self.active_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.active_path)

    def _clear_active(self) -> None:
        if self.active_path.exists():
            try:
                self.active_path.unlink()
            except OSError:
                pass

    def _append_completed_trace(self, session: Dict[str, Any]) -> None:
        existing: List[str] = []
        if self.jsonl_path.exists():
            existing = [
                ln for ln in self.jsonl_path.read_text(encoding="utf-8-sig").splitlines()
                if ln.strip()
            ]
        existing.append(json.dumps(session, ensure_ascii=False))
        if len(existing) > MAX_TRACES_RETAINED:
            existing = existing[-MAX_TRACES_RETAINED:]
        tmp = self.jsonl_path.with_suffix(".tmp")
        tmp.write_text("\n".join(existing) + "\n", encoding="utf-8")
        tmp.replace(self.jsonl_path)

    def start_trace(self, label: str = "") -> Dict[str, Any]:
        """Finalize any prior non-empty active trace and start a new explicit session."""
        prev = self._read_active()
        if prev and prev.get("steps"):
            self._append_completed_trace(prev)

        now = time.time()
        trace_id = f"tr_{int(now * 1000)}_{secrets.token_hex(3)}"
        session = {
            "traceId": trace_id,
            "label": label or "",
            "explicit": True,
            "startedAt": now,
            "updatedAt": now,
            "targetWindow": {},
            "steps": [],
        }
        self._write_active(session)
        return {"ok": True, "status": "TRACE_STARTED", "traceId": trace_id, "label": label or ""}

    def end_trace(self) -> Dict[str, Any]:
        """Finalize the active trace session into traces.jsonl."""
        active = self._read_active()
        self._clear_active()
        if not active or not active.get("steps"):
            return {"ok": False, "status": "NO_ACTIVE_TRACE_STEPS", "detail": "No recorded steps in active trace."}
        self._append_completed_trace(active)
        return {
            "ok": True,
            "status": "TRACE_SAVED",
            "traceId": active["traceId"],
            "stepCount": len(active["steps"]),
            "trace": active,
        }

    def record_step(
        self,
        pre_snap: Dict[str, Any],
        element: Dict[str, Any],
        action: str,
        val: Optional[str],
        policy_level: str,
        action_res: Dict[str, Any],
        post_snap: Optional[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        """Record one verified non-L3 action into the active trace session."""
        if not action_res or not action_res.get("ok"):
            return None
        win = pre_snap.get("window") or {}
        if policy_level == "L3" or is_l3_window(win):
            return None
        if element.get("l3Redacted") or is_l3_sensitive_text(str(element.get("name") or "")):
            return None
        if is_l3_sensitive_text(str(val or "")):
            return None

        source = "browser" if win.get("source") == "browser" else ("vision" if (element.get("source") == "vision" or str(element.get("refId") or "").startswith("v")) else "uia")
        rel_x, rel_y = _compute_rel_coords(element, win)
        locator: Dict[str, Any] = {
            "automationId": str(element.get("automationId") or ""),
            "controlType": str(element.get("controlType") or ""),
            "name": str(element.get("name") or ""),
            "className": str(element.get("className") or ""),
            "relX": rel_x,
            "relY": rel_y,
        }
        if element.get("patchHash"):
            locator["patchHash"] = str(element["patchHash"])
        if source == "browser":
            if element.get("frameId") is not None:
                locator["frameId"] = element.get("frameId")
            if element.get("backendDOMNodeId") is not None:
                locator["backendDOMNodeId"] = element.get("backendDOMNodeId")
            if element.get("origin") or win.get("origin"):
                locator["expectedOrigin"] = str(element.get("origin") or win.get("origin") or "")

        norm_action = (action or "").strip().lower()
        if norm_action == "click":
            norm_action = "invoke"
        elif norm_action == "key":
            norm_action = "hotkey"

        rec_val = val
        if norm_action in {"hotkey", "press_key"} and rec_val is not None:
            try:
                rec_val, _, _ = normalize_key_combo(str(rec_val))
            except ValueError:
                rec_val = str(rec_val).strip()

        post_el = _find_matching_post_element(element, post_snap)
        post_val = None
        if norm_action in {"set_value", "type_text"}:
            if post_el and post_el.get("valuePreview") and not str(post_el["valuePreview"]).endswith("..."):
                post_val = str(post_el["valuePreview"])
            else:
                post_val = "" if rec_val is None else str(rec_val)
        elif post_el and post_el.get("valuePreview"):
            post_val = str(post_el["valuePreview"])

        post_toggle = str(post_el.get("toggleState") or "") if post_el else ""
        post_win_title = str((post_snap or {}).get("window", {}).get("title") or win.get("title") or "")
        text_changes = _extract_post_text_changes(pre_snap, post_snap)

        win_meta = {
            "source": win.get("source") or "desktop",
            "processName": str(win.get("processName") or ""),
            "title": str(win.get("title") or ""),
            "origin": str(win.get("origin") or ""),
        }

        now = time.time()
        active = self._read_active()
        should_split = False
        if active is None:
            should_split = False
        elif not active.get("explicit", False) and active.get("steps"):
            prev_win = active.get("targetWindow") or {}
            win_changed = (
                prev_win.get("processName") != win_meta["processName"]
                or prev_win.get("origin") != win_meta["origin"]
            )
            idle_expired = (now - float(active.get("updatedAt") or now)) > AUTO_IDLE_SPLIT_SEC
            first_step = active["steps"][0]
            first_loc = first_step.get("locator") or {}
            restarts_cycle = (
                len(active["steps"]) >= 2
                and first_step.get("action") == norm_action
                and first_loc.get("automationId") == locator["automationId"]
                and first_loc.get("controlType") == locator["controlType"]
                and first_loc.get("name") == locator["name"]
            )
            if win_changed or idle_expired or restarts_cycle:
                should_split = True

        if active is not None and should_split:
            if active.get("steps"):
                self._append_completed_trace(active)
            active = None

        if active is None:
            active = {
                "traceId": f"tr_{int(now * 1000)}_{secrets.token_hex(3)}",
                "label": "",
                "explicit": False,
                "startedAt": now,
                "updatedAt": now,
                "targetWindow": win_meta,
                "steps": [],
            }
        elif not active.get("targetWindow") or not active["targetWindow"].get("processName"):
            active["targetWindow"] = win_meta

        step_entry = {
            "stepIndex": len(active["steps"]),
            "source": source,
            "action": norm_action,
            "val": rec_val,
            "policyLevel": policy_level,
            "locator": locator,
            "postValue": post_val,
            "postToggleState": post_toggle,
            "postTextChanges": text_changes,
            "postWindowTitle": post_win_title,
            "timestampUtc": now,
        }
        active["steps"].append(step_entry)
        active["updatedAt"] = now
        self._write_active(active)
        return step_entry

    def list_traces(self, include_active: bool = True) -> List[Dict[str, Any]]:
        traces: List[Dict[str, Any]] = []
        if self.jsonl_path.exists():
            for ln in self.jsonl_path.read_text(encoding="utf-8-sig").splitlines():
                if not ln.strip():
                    continue
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict) and obj.get("steps"):
                        traces.append(obj)
                except json.JSONDecodeError:
                    continue
        if include_active:
            active = self._read_active()
            if active and active.get("steps"):
                traces.append(active)
        return traces

    def get_traces_by_ids(self, trace_ids: List[str], include_active: bool = True) -> List[Dict[str, Any]]:
        by_id = {t["traceId"]: t for t in self.list_traces(include_active=include_active) if t.get("traceId")}
        return [by_id[tid] for tid in trace_ids if tid in by_id]
