"""
Router for Tier 2 Vision trigger conditions.
"""

from typing import Dict, Any, Tuple
import sys
import os

# Ensure cli/policy.py is reachable
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
try:
    from cli.policy import is_l3_window
except ImportError:
    def is_l3_window(win: Any) -> bool:
        return False


def should_trigger_tier2(snapshot: Dict[str, Any], force_vision: bool = False) -> Tuple[bool, str]:
    """
    Determine whether Tier 2 Vision processing should be triggered for a given UIA snapshot.
    """
    window = snapshot.get("window", {})
    if is_l3_window(window):
        return (False, "L3_SENSITIVE_WINDOW_SKIP")

    if force_vision:
        return (True, "FORCED_VISION_FLAG")

    win_bounds = window.get("bounds", {})
    win_w = float(win_bounds.get("w", 0))
    win_h = float(win_bounds.get("h", 0))
    win_y = float(win_bounds.get("y", 0))

    elements = snapshot.get("elements", [])
    title_cutoff = float(window.get("clientTopOffset") if window.get("clientTopOffset") is not None else 28.0)
    interactive_count = 0
    for el in elements:
        bounds = el.get("bounds", {})
        ey = float(bounds.get("y", 0))
        patterns = el.get("patterns")
        if patterns and ey >= win_y + title_cutoff:
            interactive_count += 1

    if win_w > 300 and win_h > 300 and interactive_count < 3:
        return (True, f"SPARSE_UIA_TREE ({interactive_count} interactive nodes on {int(win_w)}x{int(win_h)})")

    max_empty_ratio = float(snapshot.get("maxEmptyContainerRatio") or 0.0)
    
    # Also inspect elements for Pane/Custom/Document covering > 40% of window area with no interactive children inside
    if max_empty_ratio == 0.0 and win_w > 0 and win_h > 0:
        win_area = win_w * win_h
        for el in elements:
            ctype = el.get("controlType", "")
            if ctype in ("Pane", "Custom", "Document", "Group"):
                eb = el.get("bounds", {})
                ew = float(eb.get("w", 0))
                eh = float(eb.get("h", 0))
                if (ew * eh) / win_area > 0.40:
                    # check if it has interactive children
                    has_interactive = False
                    el_id = el.get("refId")
                    for child in elements:
                        # simple heuristic if parent/child or spatial containment
                        cb = child.get("bounds", {})
                        cx, cy, cw, ch = float(cb.get("x", 0)), float(cb.get("y", 0)), float(cb.get("w", 0)), float(cb.get("h", 0))
                        ex, ey = float(eb.get("x", 0)), float(eb.get("y", 0))
                        if cx >= ex and cy >= ey and (cx + cw) <= (ex + ew) and (cy + ch) <= (ey + eh):
                            if child.get("patterns"):
                                has_interactive = True
                                break
                    if not has_interactive:
                        max_empty_ratio = 0.45 # trigger condition

    if max_empty_ratio > 0.40:
        return (True, f"EMPTY_CANVAS_CONTAINER ({max_empty_ratio:.2f} > 0.40)")

    return (False, "SUFFICIENT_UIA_COVERAGE")
