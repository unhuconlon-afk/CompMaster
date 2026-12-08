"""Skill Compiler (Patch 7) and HMAC-Signed Skill Store."""

from collections import defaultdict
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sys
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from policy import classify_action, is_l3_sensitive_text, is_l3_window, normalize_key_combo
from .models import Postcondition, validate_skill_id


class SkillCompilationError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class SkillTamperedError(Exception):
    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.code = "SKILL_TAMPERED"
        self.detail = detail


def extract_structural_signature(trace: Dict[str, Any]) -> str:
    """Compute a deterministic signature over window + step actions & locator structures."""
    win = trace.get("targetWindow") or {}
    parts = [
        f"win:{win.get('source', 'desktop')}|{win.get('processName', '')}|{win.get('origin', '')}"
    ]
    for st in trace.get("steps", []):
        loc = st.get("locator") or {}
        ctype = str(loc.get("controlType") or "")
        auto_id = str(loc.get("automationId") or "")
        loc_name = "" if (ctype == "Window" and not auto_id) else loc.get("name", "")
        parts.append(
            f"{st.get('source', 'uia')}|{st.get('action', '')}|"
            f"{ctype}|{auto_id}|{loc_name}"
        )
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:16]


def _is_numeric_series(values: List[str]) -> bool:
    if not values:
        return False
    for v in values:
        try:
            float(v)
        except (TypeError, ValueError):
            return False
    return True


def _parameterize_text_with_slots(text: str, slot_map: Dict[str, str]) -> str:
    out = text
    # Replace longest non-empty slot values first to avoid partial collisions.
    for slot_token, raw_val in sorted(slot_map.items(), key=lambda kv: len(kv[1]), reverse=True):
        if raw_val and raw_val in out:
            out = out.replace(raw_val, slot_token)
    return out


def _infer_postcondition(
    step_idx: int,
    norm_action: str,
    val_template: Optional[str],
    loc: Dict[str, Any],
    traces: List[Dict[str, Any]],
    per_trace_slot_values: List[Dict[str, str]],
) -> Dict[str, Any]:
    auto_id = str(loc.get("automationId") or "")
    ctype = str(loc.get("controlType") or "")

    if norm_action == "set_value" and (val_template is not None):
        return Postcondition(
            kind="value_equals",
            automationId=auto_id or None,
            controlType=ctype or None,
            expected=val_template,
            timeoutMs=1500,
        ).to_dict()

    if norm_action == "type_text" and (val_template is not None) and auto_id:
        return Postcondition(
            kind="value_equals",
            automationId=auto_id,
            controlType=ctype or None,
            expected=val_template,
            timeoutMs=1500,
        ).to_dict()

    if norm_action == "toggle":
        toggle_vals = [
            str(tr["steps"][step_idx].get("postToggleState") or "").strip()
            for tr in traces
        ]
        if toggle_vals and all(toggle_vals) and len(set(t.lower() for t in toggle_vals)) == 1:
            return Postcondition(
                kind="toggle_state",
                automationId=auto_id or None,
                controlType=ctype or None,
                expected=toggle_vals[0],
                timeoutMs=1500,
            ).to_dict()
        return Postcondition(kind="tree_hash_changed", timeoutMs=1500).to_dict()

    # For invoke/click/select: inspect deterministic postTextChanges across traces
    change_maps: List[Dict[str, Dict[str, str]]] = []
    for tr in traces:
        cmap: Dict[str, Dict[str, str]] = {}
        for ch in tr["steps"][step_idx].get("postTextChanges") or []:
            key = str(ch.get("automationId") or "") or f"type:{ch.get('controlType', '')}"
            if key not in cmap:
                cmap[key] = ch
        change_maps.append(cmap)

    common_keys = set(change_maps[0].keys()) if change_maps else set()
    for cm in change_maps[1:]:
        common_keys &= set(cm.keys())

    def _change_sort_key(k: str) -> tuple[int, str]:
        ch0 = change_maps[0].get(k) or {}
        ct0 = str(ch0.get("controlType") or "").lower()
        prio = 0 if ct0 in {"text", "statusbar", "visiontext"} else 1
        return (prio, k)

    for key in sorted(common_keys, key=_change_sort_key):
        templates: List[str] = []
        target_ct = ""
        target_auto_id = ""
        for t_idx, cm in enumerate(change_maps):
            ch = cm[key]
            target_ct = str(ch.get("controlType") or "Text")
            target_auto_id = str(ch.get("automationId") or "")
            raw_txt = str(ch.get("name") or ch.get("valuePreview") or "").strip()
            if not raw_txt:
                templates = []
                break
            templates.append(_parameterize_text_with_slots(raw_txt, per_trace_slot_values[t_idx]))
        if templates and len(set(templates)) == 1 and templates[0]:
            return Postcondition(
                kind="text_contains",
                automationId=target_auto_id or None,
                controlType=target_ct or "Text",
                expected=templates[0],
                timeoutMs=1500,
            ).to_dict()

    if norm_action in {"hotkey", "press_key", "key"}:
        titles = [str(tr["steps"][step_idx].get("postWindowTitle") or "").strip() for tr in traces]
        win0_title = str((traces[0].get("targetWindow") or {}).get("title") or "").strip()
        if titles and all(titles) and len(set(titles)) == 1 and titles[0] != win0_title:
            return Postcondition(
                kind="window_title_contains",
                expected=titles[0],
                timeoutMs=1500,
            ).to_dict()

    return Postcondition(kind="tree_hash_changed", timeoutMs=1500).to_dict()


def compile_skill_from_traces(
    skill_id: str,
    traces: List[Dict[str, Any]],
    description: str = "",
) -> Dict[str, Any]:
    """
    Compile >= 2 structurally compatible verified traces into a parameterized,
    L3-safe, postcondition-verified CompiledSkill dictionary (Patch 7).
    """
    safe_id = validate_skill_id(skill_id)
    if len(traces) < 2:
        raise SkillCompilationError(
            "INSUFFICIENT_TRACES",
            f"Skill compilation requires at least 2 verified traces (got {len(traces)}).",
        )

    sigs = [extract_structural_signature(tr) for tr in traces]
    if len(set(sigs)) != 1:
        raise SkillCompilationError(
            "INCOMPATIBLE_TRACES",
            "Selected traces have different UI action sequences and cannot compile into one skill.",
        )

    step_count = len(traces[0].get("steps") or [])
    if step_count == 0:
        raise SkillCompilationError("INSUFFICIENT_TRACES", "Traces contain zero steps.")

    # Security pre-check: reject any L3 trace, window, element, or secret argument value.
    for tr in traces:
        win = tr.get("targetWindow") or {}
        if is_l3_window(win):
            raise SkillCompilationError("L3_NOT_COMPILABLE", "Cannot compile skill targeting an L3 window.")
        for st in tr.get("steps", []):
            loc = st.get("locator") or {}
            st_act = str(st.get("action") or "")
            st_val = str(st.get("val") or "")
            st_cmd = st_val if st_act.lower() in {"press_key", "hotkey", "type_text", "key"} else f"{st_act} {st_val}"
            level, reason = classify_action(win, loc, st_act, st_cmd)
            if st.get("policyLevel") == "L3" or level == "L3" or is_l3_sensitive_text(st_val):
                raise SkillCompilationError("L3_NOT_COMPILABLE", f"L3 step cannot be compiled: {reason}")

    # Pass 1: Infer $arg_0..$arg_N slots and inputSchema across step values.
    slot_idx = 0
    schema_properties: Dict[str, Any] = {}
    required_slots: List[str] = []
    per_trace_slot_values: List[Dict[str, str]] = [{} for _ in traces]
    step_val_templates: List[Optional[str]] = []

    for i in range(step_count):
        raw_vals = [tr["steps"][i].get("val") for tr in traces]
        non_none = [str(v) for v in raw_vals if v is not None]
        if not non_none:
            step_val_templates.append(None)
            continue

        step_act = str(traces[0]["steps"][i].get("action") or "").strip().lower()
        norm_vals: List[str] = []
        for rv in raw_vals:
            sval = "" if rv is None else str(rv)
            if step_act in {"hotkey", "press_key", "key"} and sval:
                try:
                    sval, _, _ = normalize_key_combo(sval)
                except ValueError:
                    sval = sval.strip()
            norm_vals.append(sval)

        distinct_vals = list(dict.fromkeys(norm_vals))
        if len(distinct_vals) > 1:
            slot_name = f"arg_{slot_idx}"
            slot_token = f"${slot_name}"
            slot_idx += 1
            loc = traces[0]["steps"][i].get("locator") or {}
            field_label = loc.get("name") or loc.get("automationId") or f"Step {i} value"
            inferred_type = "number" if _is_numeric_series(distinct_vals) else "string"
            schema_properties[slot_name] = {
                "type": inferred_type,
                "description": str(field_label),
                "examples": distinct_vals[:5],
            }
            required_slots.append(slot_name)
            for t_idx, nv in enumerate(norm_vals):
                per_trace_slot_values[t_idx][slot_token] = nv
            step_val_templates.append(slot_token)
        else:
            step_val_templates.append(str(distinct_vals[0]))

    # Pass 2: Build CompiledSteps + deterministic Postconditions.
    compiled_steps: List[Dict[str, Any]] = []
    requires_approval = False
    win0 = traces[0].get("targetWindow") or {}

    for i in range(step_count):
        base_step = traces[0]["steps"][i]
        loc = dict(base_step.get("locator") or {})
        rel_xs = [float((tr["steps"][i].get("locator") or {}).get("relX", -1.0)) for tr in traces]
        rel_ys = [float((tr["steps"][i].get("locator") or {}).get("relY", -1.0)) for tr in traces]
        valid_x = [x for x in rel_xs if x >= 0.0]
        valid_y = [y for y in rel_ys if y >= 0.0]
        if valid_x:
            loc["relX"] = round(sum(valid_x) / len(valid_x), 4)
        if valid_y:
            loc["relY"] = round(sum(valid_y) / len(valid_y), 4)

        lvl, _ = classify_action(win0, loc, base_step.get("action", ""), str(step_val_templates[i] or ""))
        step_policy = "L2" if (base_step.get("policyLevel") == "L2" or lvl == "L2") else lvl
        if step_policy == "L2":
            requires_approval = True

        postcond = _infer_postcondition(
            i,
            str(base_step.get("action") or "").lower(),
            step_val_templates[i],
            loc,
            traces,
            per_trace_slot_values,
        )
        compiled_steps.append({
            "stepIndex": i,
            "source": str(base_step.get("source") or "uia"),
            "action": str(base_step.get("action") or "invoke"),
            "valTemplate": step_val_templates[i],
            "policyLevel": step_policy,
            "locator": loc,
            "postcondition": postcond,
        })

    final_pc: Optional[Dict[str, Any]] = None
    last_pc = compiled_steps[-1].get("postcondition")
    if isinstance(last_pc, dict) and last_pc.get("kind") and last_pc.get("kind") != "tree_hash_changed":
        final_pc = dict(last_pc)

    return {
        "skillId": safe_id,
        "version": 1,
        "description": description or f"Compiled skill '{safe_id}' for {win0.get('processName') or 'app'}",
        "structuralSignature": sigs[0],
        "targetWindow": win0,
        "inputSchema": {
            "type": "object",
            "properties": schema_properties,
            "required": required_slots,
        },
        "steps": compiled_steps,
        "requiresApproval": requires_approval,
        "finalPostcondition": final_pc,
        "compiledFromTraces": [str(tr.get("traceId") or "") for tr in traces],
        "stats": {"runs": 0, "heals": 0, "avgStepMs": 0.0},
    }


def mine_compilable_skills(state_dir: Path, min_runs: int = 2) -> Dict[str, Any]:
    """Group traces by structural signature and compile every group with >= min_runs."""
    from .trace_recorder import TraceRecorder

    recorder = TraceRecorder(state_dir)
    traces = recorder.list_traces(include_active=True)
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for tr in traces:
        groups[extract_structural_signature(tr)].append(tr)

    store = SkillStore(state_dir)
    compiled: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []

    for sig, grp in sorted(groups.items()):
        if len(grp) < max(2, min_runs):
            continue
        skill_id = f"skill_{sig[:8]}"
        try:
            skill = compile_skill_from_traces(skill_id, grp)
            store.save(skill)
            compiled.append({
                "skillId": skill["skillId"],
                "traceCount": len(grp),
                "requiresApproval": skill["requiresApproval"],
                "slots": list(skill["inputSchema"]["properties"].keys()),
            })
        except SkillCompilationError as exc:
            skipped.append({"signature": sig, "code": exc.code, "detail": exc.detail})

    return {"ok": True, "status": "MINED", "compiled": compiled, "skipped": skipped}


class SkillStore:
    """HMAC-SHA256 signed persistent skill store under <stateDir>/skills/."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.skills_dir = self.state_dir / "skills"
        self.skills_dir.mkdir(parents=True, exist_ok=True)
        self.key_file = self.state_dir / "session.key"

    def _get_or_create_key(self) -> bytes:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if self.key_file.exists():
            hex_key = self.key_file.read_text(encoding="utf-8-sig").strip()
            if len(hex_key) >= 32:
                return bytes.fromhex(hex_key)
        key = secrets.token_bytes(32)
        self.key_file.write_text(key.hex(), encoding="utf-8")
        return key

    def compute_hmac(self, skill_dict: Dict[str, Any]) -> str:
        key = self._get_or_create_key()
        payload = {k: v for k, v in skill_dict.items() if k != "skillHmac"}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def skill_path(self, skill_id: str) -> Path:
        safe_id = validate_skill_id(skill_id)
        return self.skills_dir / f"{safe_id}.json"

    def save(self, skill_dict: Dict[str, Any]) -> Path:
        path = self.skill_path(skill_dict["skillId"])
        out = dict(skill_dict)
        out["skillHmac"] = self.compute_hmac(out)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
        return path

    def load(self, skill_id: str, verify_hmac: bool = True) -> Dict[str, Any]:
        path = self.skill_path(skill_id)
        if not path.exists():
            raise FileNotFoundError(f"Skill '{skill_id}' not found.")
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SkillTamperedError(f"Corrupted skill JSON '{skill_id}': {exc}") from exc

        if not isinstance(data, dict):
            raise SkillTamperedError(f"Invalid skill object format for '{skill_id}'.")

        if verify_hmac:
            stored = str(data.get("skillHmac") or "").strip().lower()
            if not stored:
                raise SkillTamperedError(f"Missing skillHmac on '{skill_id}'.")
            expected = self.compute_hmac(data).lower()
            if not hmac.compare_digest(stored, expected):
                raise SkillTamperedError(f"HMAC signature mismatch on skill '{skill_id}'.")
        return data

    def list_skills(self) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        for p in sorted(self.skills_dir.glob("*.json")):
            sid = p.stem
            try:
                sk = self.load(sid, verify_hmac=True)
                items.append({
                    "skillId": sk.get("skillId", sid),
                    "version": sk.get("version", 1),
                    "description": sk.get("description", ""),
                    "requiresApproval": bool(sk.get("requiresApproval", False)),
                    "steps": len(sk.get("steps", [])),
                    "slots": list((sk.get("inputSchema") or {}).get("properties", {}).keys()),
                    "stats": sk.get("stats", {}),
                    "hmacValid": True,
                })
            except SkillTamperedError as exc:
                items.append({"skillId": sid, "hmacValid": False, "error": exc.detail})
            except Exception as exc:
                items.append({"skillId": sid, "hmacValid": False, "error": str(exc)})
        return items

    def delete(self, skill_id: str) -> bool:
        path = self.skill_path(skill_id)
        if path.exists():
            path.unlink()
            return True
        return False
