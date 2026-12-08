"""Deterministic Postcondition Evaluator & Slot Variable Substitution (Patch 7)."""

from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple, Union

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from policy import is_l3_sensitive_text
import tier0

_SLOT_TOKEN_RE = re.compile(r"\$(arg_\d+)\b")


def normalize_slot_args(
    args: Optional[Union[List[Any], Tuple[Any, ...], Dict[str, Any]]],
) -> Tuple[Optional[Dict[str, str]], Optional[Dict[str, Any]]]:
    """
    Normalize positional or dict args into {'arg_0': '...'} and enforce L3 checks
    on every supplied argument value.
    """
    norm: Dict[str, str] = {}
    if args is None:
        return norm, None

    if isinstance(args, (list, tuple)):
        for idx, v in enumerate(args):
            sv = "" if v is None else str(v)
            if is_l3_sensitive_text(sv):
                return None, {
                    "ok": False,
                    "status": "DENIED_L3",
                    "detail": f"L3 sensitive secret detected in $arg_{idx}.",
                }
            norm[f"arg_{idx}"] = sv
        return norm, None

    if isinstance(args, dict):
        for k, v in args.items():
            key = str(k).lstrip("$").strip()
            sv = "" if v is None else str(v)
            if is_l3_sensitive_text(sv):
                return None, {
                    "ok": False,
                    "status": "DENIED_L3",
                    "detail": f"L3 sensitive secret detected in '${key}'.",
                }
            norm[key] = sv
        return norm, None

    return None, {"ok": False, "status": "INVALID_ARGS", "detail": "Args must be a JSON array or object."}


def validate_required_slots(
    input_schema: Optional[Dict[str, Any]],
    arg_map: Dict[str, str],
) -> Optional[Dict[str, Any]]:
    required = list((input_schema or {}).get("required") or [])
    for slot_name in required:
        if slot_name not in arg_map:
            return {
                "ok": False,
                "status": "MISSING_SLOT_ARG",
                "detail": f"Missing required slot argument '${slot_name}'.",
            }
    return None


def substitute_slots(
    template: Optional[str],
    arg_map: Dict[str, str],
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Substitute $arg_0..$arg_N in a string template and enforce L3 checks."""
    if template is None:
        return None, None
    s = str(template)
    needed = _SLOT_TOKEN_RE.findall(s)
    for slot_name in needed:
        if slot_name not in arg_map:
            return None, {
                "ok": False,
                "status": "MISSING_SLOT_ARG",
                "detail": f"Template references missing slot '${slot_name}'.",
            }

    def _repl(match: re.Match) -> str:
        return arg_map[match.group(1)]

    resolved = _SLOT_TOKEN_RE.sub(_repl, s)
    if is_l3_sensitive_text(resolved):
        return None, {
            "ok": False,
            "status": "DENIED_L3",
            "detail": "Resolved argument value matches L3 sensitive policy.",
        }
    return resolved, None


def _match_elements(
    snap: Optional[Dict[str, Any]],
    automation_id: Optional[str],
    control_type: Optional[str],
) -> List[Dict[str, Any]]:
    if not snap:
        return []
    elements = snap.get("elements") or []
    out: List[Dict[str, Any]] = []
    target_id = (automation_id or "").strip()
    target_ct = (control_type or "").strip().lower()
    for el in elements:
        if target_id and str(el.get("automationId") or "") != target_id:
            continue
        if target_ct and str(el.get("controlType") or "").strip().lower() != target_ct:
            continue
        out.append(el)
    return out


def evaluate_postcondition_py(
    postcondition: Dict[str, Any],
    snap: Optional[Dict[str, Any]],
    pre_hash: str = "",
) -> Tuple[bool, str]:
    """
    Pure-Python deterministic postcondition evaluator (supports all 8 Patch 7 primitives).
    For UIA desktop steps, C# SkillReplayService handles 7 native primitives; Python
    handles 'file_exists' (Tier 0 confined) and Browser/Vision snapshot assertions.
    """
    kind = str(postcondition.get("kind") or "").strip().lower()
    expected = str(postcondition.get("expected") or "")
    auto_id = postcondition.get("automationId")
    ctype = postcondition.get("controlType")

    if kind == "file_exists":
        if not expected.strip():
            return False, "file_exists requires a non-empty file path."
        p, err = tier0._validate_tier0_path(expected)
        if err is not None or p is None:
            detail = (err or {}).get("error") or "Sensitive path blocked by L3 policy."
            return False, f"DENIED_L3: {detail}"
        if p.exists() and p.is_file():
            return True, f"File exists: {p}"
        return False, f"File not found: {p}"

    if kind == "window_title_contains":
        title = str((snap or {}).get("window", {}).get("title") or "")
        if expected.lower() in title.lower():
            return True, f"Window title '{title}' contains '{expected}'."
        return False, f"Window title '{title}' does not contain '{expected}'."

    if kind == "tree_hash_changed":
        baseline = expected if expected else pre_hash
        cur_hash = str((snap or {}).get("treeHash") or "")
        if cur_hash and cur_hash != baseline:
            return True, f"TreeHash changed from '{baseline}' to '{cur_hash}'."
        return False, f"TreeHash unchanged ('{cur_hash}')."

    if snap is None:
        return False, f"No snapshot available to verify postcondition '{kind}'."

    if kind == "element_exists":
        if auto_id:
            matches = _match_elements(snap, auto_id, ctype)
            return (bool(matches), f"Element '{auto_id}' exists." if matches else f"Element '{auto_id}' not found.")
        cands = _match_elements(snap, None, ctype)
        found = any(not expected or expected.lower() in str(e.get("name") or "").lower() for e in cands)
        return (found, f"Element matching '{expected}' exists." if found else f"Element matching '{expected}' not found.")

    if kind == "element_gone":
        if auto_id:
            matches = _match_elements(snap, auto_id, ctype)
            return (not matches, f"Element '{auto_id}' is gone." if not matches else f"Element '{auto_id}' still exists.")
        cands = _match_elements(snap, None, ctype)
        found = any(not expected or expected.lower() in str(e.get("name") or "").lower() for e in cands)
        return (not found, f"Element matching '{expected}' is gone." if not found else f"Element matching '{expected}' still exists.")

    if kind == "value_equals":
        matches = _match_elements(snap, auto_id, ctype)
        if not matches:
            return False, f"Element '{auto_id}' not found for value_equals."
        el = matches[0]
        actual = str(el.get("valuePreview") if el.get("valuePreview") is not None else el.get("name") or "")
        if actual == expected:
            return True, f"Value equals '{expected}'."
        return False, f"Expected value '{expected}', actual '{actual}'."

    if kind == "text_contains":
        if auto_id:
            matches = _match_elements(snap, auto_id, ctype)
            if not matches:
                return False, f"Element '{auto_id}' not found for text_contains."
            for el in matches:
                blob = f"{el.get('name') or ''} {el.get('valuePreview') or ''}"
                if expected.lower() in blob.lower():
                    return True, f"Element '{auto_id}' contains '{expected}'."
            return False, f"Element '{auto_id}' does not contain '{expected}'."
        cands = _match_elements(snap, None, ctype)
        for el in cands:
            blob = f"{el.get('name') or ''} {el.get('valuePreview') or ''}"
            if expected.lower() in blob.lower():
                return True, f"Window contains '{expected}'."
        for phrase in snap.get("ocrPhrases") or []:
            if expected.lower() in str(phrase).lower():
                return True, f"OCR contains '{expected}'."
        return False, f"No element contains '{expected}'."

    if kind == "toggle_state":
        matches = _match_elements(snap, auto_id, ctype)
        if not matches:
            return False, f"Element '{auto_id}' not found for toggle_state."
        actual = str(matches[0].get("toggleState") or "").strip()
        if actual.lower() == expected.lower() and actual != "":
            return True, f"ToggleState is '{actual}'."
        return False, f"Expected ToggleState '{expected}', actual '{actual}'."

    return False, f"UNSUPPORTED_POSTCONDITION: Unknown kind '{kind}'."
