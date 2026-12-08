"""
CDP Accessibility Snapshot Normalizer (`daemon.tier1_browser.aria_normalizer`).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional

# Noise roles to filter out
NOISE_ROLES = {
    "none",
    "generic",
    "inlinetextbox",
    "rootwebarea",
    "layouttable",
    "layouttablerow",
    "layouttablecell",
}

# CDP to Phase-1 UIA / Snapshot controlType mapping
ROLE_TO_CONTROL_TYPE = {
    "button": "Button",
    "link": "Hyperlink",
    "textbox": "Edit",
    "searchbox": "Edit",
    "combobox": "ComboBox",
    "checkbox": "CheckBox",
    "radio": "RadioButton",
    "menuitem": "MenuItem",
    "tab": "TabItem",
    "heading": "Heading",
    "img": "Image",
    "statictext": "Text",
    "paragraph": "Text",
    "listitem": "ListItem",
    "cell": "DataItem",
    "row": "DataItem",
}


def _normalize_role(role_val: str) -> str:
    if not role_val:
        return ""
    return role_val.strip().lower()


def _derive_patterns(control_type: str, role: str) -> List[str]:
    patterns = []
    if control_type in ("Button", "Hyperlink", "MenuItem", "TabItem", "RadioButton", "CheckBox"):
        patterns.append("invoke")
    if control_type in ("Edit", "ComboBox"):
        patterns.append("value")
    if control_type == "CheckBox":
        patterns.append("toggle")
    if control_type in ("ComboBox", "TabItem", "MenuItem"):
        patterns.append("select")
    if not patterns and role in ("button", "link", "checkbox", "tab", "menuitem"):
        patterns.append("invoke")
    return patterns


def _collect_ax_nodes(
    nodes: List[Dict[str, Any]],
    frame_id: Optional[str] = None,
    session_id: Optional[str] = None,
    origin: Optional[str] = None,
) -> List[Dict[str, Any]]:
    flattened = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if frame_id and "frameId" not in node:
            node["frameId"] = frame_id
        if session_id and "sessionId" not in node:
            node["sessionId"] = session_id
        if origin and "origin" not in node:
            node["origin"] = origin
        flattened.append(node)

        for child_key in ("children", "childNodes", "axNodes"):
            sub = node.get(child_key)
            if isinstance(sub, list) and sub:
                flattened.extend(_collect_ax_nodes(sub, frame_id, session_id, origin))
    return flattened


def normalize_cdp_snapshot(
    tab_info: Dict[str, Any],
    main_ax_nodes: List[Dict[str, Any]],
    oopif_trees: Optional[List[Dict[str, Any]]] = None,
    box_models: Optional[Dict[str, Any]] = None,
    scan_ms: float = 0.0,
    max_elements: int = 200,
) -> Dict[str, Any]:
    """Normalize CDP accessibility snapshot into Phase-1-consistent SnapshotDto format."""
    tab_id = tab_info.get("tabId", 1)
    title = tab_info.get("title", "")
    url = tab_info.get("url", "")
    origin = tab_info.get("origin", tab_info.get("url", ""))
    dpi = tab_info.get("dpi", 96)

    box_models = box_models or {}
    
    all_nodes: List[Dict[str, Any]] = []
    all_nodes.extend(_collect_ax_nodes(main_ax_nodes))

    if oopif_trees:
        for oopif in oopif_trees:
            if not isinstance(oopif, dict):
                continue
            f_id = oopif.get("frameId")
            s_id = oopif.get("sessionId")
            orig = oopif.get("origin")
            nodes = oopif.get("axNodes", oopif.get("nodes", []))
            if isinstance(nodes, list):
                all_nodes.extend(_collect_ax_nodes(nodes, frame_id=f_id, session_id=s_id, origin=orig))
            bm = oopif.get("boxModels")
            if isinstance(bm, dict):
                box_models.update(bm)

    raw_node_count = len(all_nodes)
    filtered_elements: List[Dict[str, Any]] = []
    counter = 1

    for node in all_nodes:
        if node.get("ignored") is True:
            continue

        role_obj = node.get("role", {})
        role_val = role_obj.get("value", "") if isinstance(role_obj, dict) else str(role_obj)
        norm_role = _normalize_role(role_val)

        if norm_role in NOISE_ROLES:
            continue

        name_obj = node.get("name", {})
        name_val = name_obj.get("value", "") if isinstance(name_obj, dict) else str(name_obj)
        
        val_obj = node.get("value", {})
        val_val = val_obj.get("value", "") if isinstance(val_obj, dict) else str(val_obj)

        if norm_role in ("statictext", "text", "inlinetextbox") and not name_val.strip():
            continue

        control_type = ROLE_TO_CONTROL_TYPE.get(norm_role, "Text" if norm_role in ("text", "statictext") else "Button")
        patterns = _derive_patterns(control_type, norm_role)

        backend_node_id = node.get("backendDOMNodeId")
        frame_id = node.get("frameId")
        session_id = node.get("sessionId")
        node_origin = node.get("origin", origin)

        bounds = [0, 0, 0, 0]
        # Check backendDOMNodeId or nodeId in box_models
        lookup_keys = []
        if backend_node_id is not None:
            lookup_keys.append(str(backend_node_id))
        node_id_val = node.get("nodeId")
        if node_id_val is not None:
            lookup_keys.append(str(node_id_val))

        for lk in lookup_keys:
            if lk in box_models:
                b = box_models[lk]
                if isinstance(b, list) and len(b) >= 4:
                    bounds = [b[0], b[1], b[2], b[3]]
                    break
                elif isinstance(b, dict):
                    bounds = [b.get("x", 0), b.get("y", 0), b.get("w", b.get("width", 0)), b.get("h", b.get("height", 0))]
                    break

        ref_id = f"e{counter}"
        element = {
            "refId": ref_id,
            "controlType": control_type,
            "name": name_val,
            "value": val_val,
            "role": norm_role,
            "patterns": patterns,
            "bounds": bounds,
            "backendDOMNodeId": backend_node_id,
        }
        if frame_id:
            element["frameId"] = frame_id
        if session_id:
            element["sessionId"] = session_id
        if node_origin:
            element["origin"] = node_origin

        filtered_elements.append(element)
        counter += 1
        if len(filtered_elements) >= max_elements:
            break

    canonical_elements_json = json.dumps(filtered_elements, sort_keys=True, separators=(",", ":"))
    full_hash = hashlib.sha256(canonical_elements_json.encode("utf-8")).hexdigest()
    tree_hash = full_hash[:16]

    snapshot = {
        "window": {
            "source": "browser",
            "hwnd": f"tab:{tab_id}",
            "pid": 0,
            "processName": "chrome.exe",
            "title": title,
            "url": url,
            "origin": origin,
            "dpi": dpi,
            "integrityLevel": "Medium",
            "bounds": [0, 0, 1920, 1080],
        },
        "rawNodeCount": raw_node_count,
        "filteredNodeCount": len(filtered_elements),
        "scanMs": float(scan_ms),
        "cached": True,
        "treeHash": tree_hash,
        "elements": filtered_elements,
    }

    return snapshot
