"""Bounded Self-Healer for non-L2/L3 compiled skill steps."""

from difflib import SequenceMatcher
import json
import math
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from policy import classify_action
from daemon.tier2_vision.detector import hash_similarity

MAX_HEALS_PER_STEP = 1
MAX_HEALS_PER_RUN = 2
MIN_HEAL_SCORE = 0.72
MIN_HEAL_MARGIN = 0.15

_ACTION_REQUIRED_PATTERN = {
    "invoke": "invoke",
    "click": "invoke",
    "set_value": "value",
    "toggle": "toggle",
    "select": "select",
    "expand": "expand",
    "scroll_item": "scroll_item",
}


def _name_similarity(a: str, b: str) -> float:
    sa = (a or "").strip().lower()
    sb = (b or "").strip().lower()
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return SequenceMatcher(None, sa, sb).ratio()


def _common_prefix_ratio(a: str, b: str) -> float:
    sa = (a or "").strip()
    sb = (b or "").strip()
    if not sa or not sb:
        return 0.0
    n = 0
    for ca, cb in zip(sa, sb):
        if ca == cb:
            n += 1
        else:
            break
    return n / max(len(sa), len(sb))


def _rel_coords(el: Dict[str, Any], win: Dict[str, Any]) -> tuple[float, float]:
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
    rx = max(0.0, min(1.0, (cx - float(wb.get("x") or 0.0)) / win_w))
    ry = max(0.0, min(1.0, (cy - float(wb.get("y") or 0.0)) / win_h))
    return (round(rx, 4), round(ry, 4))


def _anchor_proximity(old_rx: float, old_ry: float, new_rx: float, new_ry: float) -> float:
    if old_rx < 0 or old_ry < 0 or new_rx < 0 or new_ry < 0:
        return 0.5
    dist = math.hypot(new_rx - old_rx, new_ry - old_ry)
    return max(0.0, 1.0 - (dist / 0.5))


def _fetch_live_snapshot(
    state_dir: Path,
    hwnd: str,
    ipc_caller: Optional[Callable],
    engine_caller: Optional[Callable],
) -> Optional[Dict[str, Any]]:
    if ipc_caller is not None:
        ipc = ipc_caller(state_dir, "snapshot", {"hwnd": hwnd})
        if ipc and ipc.get("ok") and ipc.get("resultJson"):
            return json.loads(ipc["resultJson"])
    if engine_caller is not None:
        snap = engine_caller(["snapshot", "--hwnd", hwnd])
        if isinstance(snap, dict) and snap.get("window"):
            return snap
    return None


def score_uia_candidates(
    old_locator: Dict[str, Any],
    action: str,
    resolved_val: Optional[str],
    live_snap: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Score UIA candidate elements deterministically using identity, anchor, class & prefix."""
    win = live_snap.get("window") or {}
    old_type = str(old_locator.get("controlType") or "").strip().lower()
    old_name = str(old_locator.get("name") or "")
    old_class = str(old_locator.get("className") or "")
    old_id = str(old_locator.get("automationId") or "")
    old_rx = float(old_locator.get("relX", -1.0))
    old_ry = float(old_locator.get("relY", -1.0))
    req_pat = _ACTION_REQUIRED_PATTERN.get(action.strip().lower(), "")

    scored: List[Dict[str, Any]] = []
    for el in live_snap.get("elements", []):
        if str(el.get("controlType") or "").strip().lower() != old_type:
            continue
        if not el.get("isEnabled", True):
            continue
        pats = {str(p).lower() for p in (el.get("patterns") or [])}
        if req_pat and pats and req_pat not in pats:
            continue

        # Never auto-heal onto an L2 or L3 control!
        cand_lvl, _ = classify_action(win, el, action, resolved_val or "")
        if cand_lvl in {"L2", "L3"}:
            continue

        cand_name = str(el.get("name") or "")
        cand_class = str(el.get("className") or "")
        cand_id = str(el.get("automationId") or "")
        new_rx, new_ry = _rel_coords(el, win)

        name_sim = _name_similarity(old_name, cand_name)
        anchor_prox = _anchor_proximity(old_rx, old_ry, new_rx, new_ry)
        if not old_class or not cand_class:
            class_match = 0.5
        elif old_class == cand_class:
            class_match = 1.0
        else:
            class_match = 0.0
        id_pref = _common_prefix_ratio(old_id, cand_id)

        total = round(
            0.50 * name_sim + 0.25 * anchor_prox + 0.15 * class_match + 0.10 * id_pref,
            4,
        )
        scored.append({
            "score": total,
            "element": el,
            "locator": {
                "automationId": cand_id,
                "controlType": str(el.get("controlType") or ""),
                "name": cand_name,
                "className": cand_class,
                "relX": new_rx,
                "relY": new_ry,
            },
        })

    scored.sort(key=lambda item: item["score"], reverse=True)
    return scored


def score_vision_candidates(
    old_locator: Dict[str, Any],
    action: str,
    resolved_val: Optional[str],
    live_snap: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Score Vision elements using OCR text similarity, relative anchor, and v2: patch hash."""
    win = live_snap.get("window") or {}
    old_name = str(old_locator.get("name") or "")
    old_rx = float(old_locator.get("relX", -1.0))
    old_ry = float(old_locator.get("relY", -1.0))
    old_hash = str(old_locator.get("patchHash") or "")

    scored: List[Dict[str, Any]] = []
    for el in live_snap.get("elements", []):
        if el.get("source") != "vision" and not str(el.get("controlType") or "").startswith("Vision"):
            continue
        if not el.get("isEnabled", True):
            continue
        cand_lvl, _ = classify_action(win, el, action, resolved_val or "")
        if cand_lvl in {"L2", "L3"}:
            continue

        cand_name = str(el.get("name") or "")
        new_rx, new_ry = _rel_coords(el, win)
        name_sim = _name_similarity(old_name, cand_name)
        anchor_prox = _anchor_proximity(old_rx, old_ry, new_rx, new_ry)
        cand_hash = str(el.get("patchHash") or "")
        p_sim = hash_similarity(old_hash, cand_hash) if (old_hash and cand_hash) else 0.5

        total = round(0.45 * name_sim + 0.25 * anchor_prox + 0.30 * p_sim, 4)
        scored.append({
            "score": total,
            "element": el,
            "locator": {
                "automationId": "",
                "controlType": str(el.get("controlType") or "VisionButton"),
                "name": cand_name,
                "className": "LocalVision",
                "relX": new_rx,
                "relY": new_ry,
                "patchHash": cand_hash,
            },
        })

    scored.sort(key=lambda item: item["score"], reverse=True)
    return scored


def attempt_heal(
    state_dir: Path,
    hwnd: str,
    win_info: Dict[str, Any],
    step: Dict[str, Any],
    resolved_val: Optional[str],
    ipc_caller: Optional[Callable] = None,
    engine_caller: Optional[Callable] = None,
    live_snap_override: Optional[Dict[str, Any]] = None,
    vision_snap_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Bounded self-healing resolver. Strictly refuses any L2 or L3 step.
    Requires best >= 0.72 and margin >= 0.15 over runner-up.
    """
    loc = step.get("locator") or {}
    action = str(step.get("action") or "")

    # 1. Hard L2/L3 Refusal Gate (policyLevel recorded OR live classify_action on locator)
    recorded_lvl = str(step.get("policyLevel") or "L1").upper()
    live_lvl, live_reason = classify_action(win_info, loc, action, resolved_val or "")
    if recorded_lvl == "L3" or live_lvl == "L3":
        return {"healed": False, "status": "DENIED_L3", "detail": live_reason}
    if recorded_lvl == "L2" or live_lvl == "L2":
        return {
            "healed": False,
            "status": "HEAL_REQUIRES_HUMAN_L2",
            "detail": f"Refused auto-healing L2 commit step: {live_reason}",
        }

    source = str(step.get("source") or "uia").lower()
    if source == "uia":
        snap = live_snap_override or _fetch_live_snapshot(state_dir, hwnd, ipc_caller, engine_caller)
        if not snap:
            return {"healed": False, "status": "HEAL_NO_CANDIDATE", "detail": "Unable to rescan window for UIA self-healing."}
        scored = score_uia_candidates(loc, action, resolved_val, snap)
    elif source == "vision":
        snap = vision_snap_override
        if snap is None:
            return {"healed": False, "status": "HEAL_NO_CANDIDATE", "detail": "Vision snapshot unavailable for healing."}
        scored = score_vision_candidates(loc, action, resolved_val, snap)
    else:
        return {"healed": False, "status": "HEAL_NO_CANDIDATE", "detail": f"Self-healing unsupported for source '{source}'."}

    if not scored or scored[0]["score"] < MIN_HEAL_SCORE:
        top_score = scored[0]["score"] if scored else 0.0
        return {
            "healed": False,
            "status": "HEAL_NO_CANDIDATE",
            "detail": f"No UI candidate reached threshold {MIN_HEAL_SCORE} (best={top_score}).",
        }

    margin = (scored[0]["score"] - scored[1]["score"]) if len(scored) > 1 else 1.0
    if len(scored) > 1 and margin < MIN_HEAL_MARGIN:
        return {
            "healed": False,
            "status": "HEAL_AMBIGUOUS",
            "detail": f"Top two candidates too close (best={scored[0]['score']}, second={scored[1]['score']}, margin={margin:.3f} < {MIN_HEAL_MARGIN}).",
        }

    return {
        "healed": True,
        "status": "HEALED_CANDIDATE",
        "newLocator": scored[0]["locator"],
        "matchedElement": scored[0]["element"],
        "score": scored[0]["score"],
        "margin": round(margin, 4),
    }
