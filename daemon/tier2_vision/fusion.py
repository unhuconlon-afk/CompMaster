"""
Fusion module combining UIA elements, OCR phrases, and detector boxes.
"""

from typing import Dict, Any, List, Optional
import hashlib
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
try:
    from cli.policy import is_l3_window, is_l3_sensitive_text, mask_l3_elements
except ImportError:
    def is_l3_window(win: Any) -> bool:
        return False
    def is_l3_sensitive_text(text: str) -> bool:
        return False
    def mask_l3_elements(elements: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return elements

from .detector import read_png_rgba, compute_patch_dhash_from_rgba


def compute_iou(box_a: Dict[str, Any], box_b: Dict[str, Any]) -> float:
    ax, ay, aw, ah = float(box_a.get("x", 0)), float(box_a.get("y", 0)), float(box_a.get("w", 0)), float(box_a.get("h", 0))
    bx, by, bw, bh = float(box_b.get("x", 0)), float(box_b.get("y", 0)), float(box_b.get("w", 0)), float(box_b.get("h", 0))

    inter_x1 = max(ax, bx)
    inter_y1 = max(ay, by)
    inter_x2 = min(ax + aw, bx + bw)
    inter_y2 = min(ay + ah, by + bh)

    if inter_x2 <= inter_x1 or inter_y2 <= inter_y1:
        return 0.0

    inter_area = (inter_x2 - inter_x1) * (inter_y2 - inter_y1)
    area_a = aw * ah
    area_b = bw * bh
    union_area = area_a + area_b - inter_area

    if union_area <= 0.0:
        return 0.0

    return inter_area / union_area


def containment_ratio(inner: Dict[str, Any], outer: Dict[str, Any]) -> float:
    ix, iy, iw, ih = float(inner.get("x", 0)), float(inner.get("y", 0)), float(inner.get("w", 0)), float(inner.get("h", 0))
    ox, oy, ow, oh = float(outer.get("x", 0)), float(outer.get("y", 0)), float(outer.get("w", 0)), float(outer.get("h", 0))

    inter_x1 = max(ix, ox)
    inter_y1 = max(iy, oy)
    inter_x2 = min(ix + iw, ox + ow)
    inter_y2 = min(iy + ih, oy + oh)

    if inter_x2 <= inter_x1 or inter_y2 <= inter_y1:
        return 0.0

    inter_area = (inter_x2 - inter_x1) * (inter_y2 - inter_y1)
    inner_area = iw * ih

    if inner_area <= 0.0:
        return 0.0

    return inter_area / max(1.0, inner_area)


def fuse_uia_and_vision(
    snapshot: Dict[str, Any],
    ocr_phrases: List[Dict[str, Any]],
    detector_boxes: List[Dict[str, Any]],
    image_path: Optional[str] = None,
    vision_reason: str = "",
    client_top_offset: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Fuse UIA elements with OCR phrases and detector boxes.
    """
    window = snapshot.get("window", {})
    if is_l3_window(window):
        # Redacted L3 snapshot
        return {
            "window": window,
            "elements": mask_l3_elements(snapshot.get("elements", [])),
            "filteredNodeCount": len(snapshot.get("elements", [])),
            "visionTriggered": False,
            "visionReason": "L3_SENSITIVE_WINDOW_SKIP",
            "visionCount": 0
        }

    # Defer PNG pixel decoding unless at least one candidate is missing a precomputed patchHash.
    rgba_cache: Optional[tuple[int, int, bytes]] = None
    rgba_attempted = False

    def _ensure_rgba() -> Optional[tuple[int, int, bytes]]:
        nonlocal rgba_cache, rgba_attempted
        if rgba_attempted:
            return rgba_cache
        rgba_attempted = True
        if image_path and os.path.exists(image_path):
            try:
                rgba_cache = read_png_rgba(image_path)
            except Exception:
                rgba_cache = None
        return rgba_cache

    # Combine ocr_phrases and detector_boxes into candidate vision boxes
    candidates = []

    # 1. Add OCR phrases as candidates (bare text until matched to a detector box)
    for p in ocr_phrases:
        candidates.append({
            "text": p.get("text", ""),
            "bounds": p.get("bounds", {}),
            "confidence": p.get("confidence", 0.9),
            "hasOcrText": True,
            "hasDetectorBox": False,
            "source": "ocr"
        })

    # 2. Add or merge detector boxes
    for d in detector_boxes:
        rect = d.get("bounds") if isinstance(d.get("bounds"), dict) else d
        db = {
            "x": float(rect.get("x", 0)),
            "y": float(rect.get("y", 0)),
            "w": float(rect.get("w", 0)),
            "h": float(rect.get("h", 0)),
        }
        dw, dh = db["w"], db["h"]
        if dw <= 0 or dh <= 0 or dw > 520 or dh > 160:
            # drop invalid or huge container boxes
            continue

        # Check if any OCR phrase overlaps/is inside detector box
        matched_ocr = None
        for cand in candidates:
            if cand.get("hasOcrText"):
                cb = cand.get("bounds", {})
                if compute_iou(cb, db) >= 0.30 or containment_ratio(cb, db) >= 0.70:
                    matched_ocr = cand
                    break

        if matched_ocr:
            # expand/snap candidate bounds to detector box bounds
            matched_ocr["bounds"] = db
            matched_ocr["hasDetectorBox"] = True
            matched_ocr["patchHash"] = d.get("patchHash", "0000000000000000")
        else:
            # remaining detector box without OCR text
            candidates.append({
                "text": "",
                "bounds": db,
                "confidence": d.get("confidence", 0.9),
                "hasOcrText": False,
                "hasDetectorBox": True,
                "patchHash": d.get("patchHash", "0000000000000000"),
                "source": "detector"
            })

    win_bounds = window.get("bounds", {})
    win_x = float(win_bounds.get("x", 0))
    win_y = float(win_bounds.get("y", 0))
    top_cutoff = float(client_top_offset) if client_top_offset is not None else float(window.get("clientTopOffset") if window.get("clientTopOffset") is not None else 30.0)

    # Drop titlebar OCR candidates up front using dynamic ClientTopOffset (M1: supports frameless Electron & High-DPI)
    filtered_candidates = [
        cand for cand in candidates
        if float(cand.get("bounds", {}).get("y", 0)) >= win_y + top_cutoff
    ]

    # Deduplicate overlapping vision candidates against each other (IoU >= 0.65, preferring OCR)
    deduped_candidates = []
    for cand in filtered_candidates:
        skip = False
        for existing in deduped_candidates:
            if compute_iou(cand.get("bounds", {}), existing.get("bounds", {})) >= 0.65:
                if cand.get("hasOcrText") and not existing.get("hasOcrText"):
                    deduped_candidates.remove(existing)
                    break
                else:
                    skip = True
                    break
        if not skip:
            deduped_candidates.append(cand)

    # Match candidates against interactive UIA and static named UIA elements first;
    # only surviving vision elements without a C#-supplied patchHash decode the PNG lazily.
    uia_elements = [dict(e) for e in snapshot.get("elements", [])]
    interactive_roles = {
        "button", "checkbox", "radiobutton", "edit", "combobox",
        "hyperlink", "menuitem", "tabitem", "listitem", "treeitem", "slider",
    }

    def _is_interactive_uia(u: Dict[str, Any]) -> bool:
        if u.get("patterns"):
            return True
        return str(u.get("controlType", "")).strip().lower() in interactive_roles

    def _is_covered_named_non_container_uia(u: Dict[str, Any]) -> bool:
        ctype = str(u.get("controlType", "")).strip().lower()
        if ctype in {"pane", "custom", "document", "group", "window"}:
            return False
        return bool(str(u.get("name") or "").strip())

    vision_elements = []
    idx = 1

    for cand in deduped_candidates:
        cand_bounds = cand.get("bounds", {})
        cand_text = cand.get("text", "")
        if float(cand_bounds.get("y", 0)) < win_y + top_cutoff:
            continue

        matched_uia = None
        matched_named_static = False

        for uia in uia_elements:
            ub = uia.get("bounds", {})
            iou = compute_iou(cand_bounds, ub)
            cont = containment_ratio(cand_bounds, ub)

            if iou >= 0.6 or cont >= 0.80:
                if _is_interactive_uia(uia):
                    matched_uia = uia
                    break
                if _is_covered_named_non_container_uia(uia) and cand_text:
                    matched_named_static = True
                    break

        if matched_named_static:
            continue

        if matched_uia:
            uia_name = matched_uia.get("name", "").strip()
            if not uia_name and cand_text:
                matched_uia["name"] = cand_text
                matched_uia["ocrEnriched"] = True
                if cand.get("patchHash") and cand.get("patchHash") != "0000000000000000" and not matched_uia.get("patchHash"):
                    matched_uia["patchHash"] = cand.get("patchHash")
            if uia_name or cand_text or matched_uia.get("patterns"):
                continue

        patch_hash = cand.get("patchHash", "")
        if not patch_hash or patch_hash == "0000000000000000":
            rgba_info = _ensure_rgba()
            if rgba_info is not None:
                img_w, img_h, rgba_data = rgba_info
                lx = int(float(cand_bounds.get("x", 0)) - win_x)
                ly = int(float(cand_bounds.get("y", 0)) - win_y)
                lw = int(float(cand_bounds.get("w", 0)))
                lh = int(float(cand_bounds.get("h", 0)))
                patch_hash = compute_patch_dhash_from_rgba(rgba_data, img_w, img_h, (lx, ly, lw, lh))
            else:
                patch_hash = "1234567890abcdef"

        # M2 Hardening: Distinguish bordered VisionButton vs bare VisionText vs unlabeled VisionIcon
        has_box = bool(cand.get("hasDetectorBox", False))
        if cand_text and has_box:
            v_role = "VisionButton"
            v_patterns = ["invoke", "vision_click"]
        elif cand_text:
            v_role = "VisionText"
            v_patterns = ["vision_click"]
        else:
            v_role = "VisionIcon"
            v_patterns = ["invoke", "vision_click"]

        v_elem = {
            "refId": f"v{idx}",
            "controlType": v_role,
            "name": cand_text,
            "automationId": "",
            "className": "LocalVision",
            "bounds": cand_bounds,
            "isEnabled": True,
            "patterns": v_patterns,
            "source": "vision",
            "patchHash": patch_hash,
            "confidence": cand.get("confidence", 0.9)
        }
        vision_elements.append(v_elem)
        idx += 1

    # Combine UIA elements and vision elements
    fused_elements = uia_elements + vision_elements
    fused_elements = mask_l3_elements(fused_elements)

    hash_lines = [f"{window.get('hwnd', '')}|{window.get('title', '')}"]
    for e in fused_elements:
        eb = e.get("bounds", {})
        hash_lines.append(
            f"{e.get('controlType', '')}|{e.get('automationId', '')}|{e.get('name', '')}|"
            f"{e.get('isEnabled', True)}|{e.get('patchHash', '')}|{eb.get('x', 0)},{eb.get('y', 0)}"
        )
    tree_hash = hashlib.sha256("\n".join(hash_lines).encode("utf-8")).hexdigest()[:16]

    out_snap = dict(snapshot)
    out_snap["window"] = window
    out_snap["elements"] = fused_elements
    out_snap["filteredNodeCount"] = len(fused_elements)
    out_snap["treeHash"] = tree_hash
    out_snap["visionTriggered"] = True
    out_snap["visionReason"] = vision_reason
    out_snap["visionCount"] = len(vision_elements)
    if image_path:
        out_snap["captureImagePath"] = str(image_path)
    return out_snap
