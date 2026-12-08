"""Standard MCP Resources & Resource Templates (`cu://...`) for any MCP host or Tray UI."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Dict, Tuple

from cu_mcp.paths import ensure_sys_paths
from cu_mcp.registry import McpRegistry, ResourceSpec, ResourceTemplateSpec

ensure_sys_paths()

from audit_worm import WormAuditLog  # noqa: E402
from daemon.skill_compiler import SkillStore  # noqa: E402
from token_telemetry import render_dashboard_html, summarize_metrics  # noqa: E402


def _read_status(backend: Any, uri: str) -> Tuple[str, str]:
    data, _ = backend.status({"auto_start": False})
    return json.dumps(data, ensure_ascii=False, indent=2), "application/json"


def _read_windows(backend: Any, uri: str) -> Tuple[str, str]:
    data, _ = backend.state({"include_shell": False})
    if isinstance(data, str):
        return data, "text/plain"
    return json.dumps(data, ensure_ascii=False, indent=2), "application/json"


def _read_latest_snapshot(backend: Any, uri: str) -> Tuple[str, str]:
    state_dir, _ = backend.ensure_ready(False)
    snap_dir = Path(state_dir) / "snapshots"
    ymls = sorted(snap_dir.glob("s*.yml")) if snap_dir.exists() else []
    if not ymls:
        return "# No snapshot captured yet. Call cu_state first.\nelements: []\n", "text/yaml"
    return ymls[-1].read_text(encoding="utf-8-sig"), "text/yaml"


def _read_skills(backend: Any, uri: str) -> Tuple[str, str]:
    state_dir, _ = backend.ensure_ready(False)
    skills = SkillStore(Path(state_dir)).list_skills()
    return json.dumps({"ok": True, "skills": skills}, ensure_ascii=False, indent=2), "application/json"


def _read_skill_by_id(backend: Any, uri: str, params: Dict[str, str]) -> Tuple[str, str]:
    state_dir, _ = backend.ensure_ready(False)
    sid = params.get("skill_id") or ""
    try:
        sk = SkillStore(Path(state_dir)).load_skill(sid, verify_hmac=True)
        return json.dumps({"ok": True, "skill": sk}, ensure_ascii=False, indent=2), "application/json"
    except Exception as exc:
        return json.dumps({"ok": False, "status": "SKILL_ERROR", "detail": str(exc)}, ensure_ascii=False, indent=2), "application/json"


def _read_metrics_summary(backend: Any, uri: str) -> Tuple[str, str]:
    state_dir, _ = backend.ensure_ready(False)
    summary = summarize_metrics(Path(state_dir), limit=100)
    return json.dumps(summary, ensure_ascii=False, indent=2), "application/json"


def _read_metrics_dashboard(backend: Any, uri: str) -> Tuple[str, str]:
    state_dir, _ = backend.ensure_ready(False)
    res = render_dashboard_html(Path(state_dir))
    return Path(res["dashboardPath"]).read_text(encoding="utf-8"), "text/html"


def _read_audit_recent(backend: Any, uri: str) -> Tuple[str, str]:
    state_dir, _ = backend.ensure_ready(False)
    entries = WormAuditLog(Path(state_dir)).list_recent(limit=50)
    return json.dumps({"ok": True, "entries": entries}, ensure_ascii=False, indent=2), "application/json"


def register_all_resources(registry: McpRegistry) -> None:
    registry.register_resource(
        ResourceSpec(
            uri="cu://status",
            name="Daemon & Watchdog Status",
            description="Current CuEngine/CuWatchdog status, active client leases, policy profile, and compact token telemetry.",
            mime_type="application/json",
            reader=_read_status,
        )
    )
    registry.register_resource(
        ResourceSpec(
            uri="cu://windows",
            name="Visible Desktop Windows",
            description="L3-masked list of visible desktop windows in the real Windows session.",
            mime_type="text/plain",
            reader=_read_windows,
        )
    )
    registry.register_resource(
        ResourceSpec(
            uri="cu://snapshot/latest",
            name="Latest UI Snapshot (YAML)",
            description="Most recent sanitized UIA/DOM snapshot YAML recorded by cu_state or return_state.",
            mime_type="text/yaml",
            reader=_read_latest_snapshot,
        )
    )
    registry.register_resource(
        ResourceSpec(
            uri="cu://skills",
            name="Compiled Zero-Token Skills",
            description="List of HMAC-signed deterministic compiled skills available for 0-token replay.",
            mime_type="application/json",
            reader=_read_skills,
        )
    )
    registry.register_resource_template(
        ResourceTemplateSpec(
            uri_template="cu://skills/{skill_id}",
            name="Compiled Skill Definition",
            description="Detailed steps and metadata for a specific HMAC-verified compiled skill.",
            mime_type="application/json",
            pattern=re.compile(r"^cu://skills/(?P<skill_id>[A-Za-z0-9_.\-]+)$"),
            reader=_read_skill_by_id,
        )
    )
    registry.register_resource(
        ResourceSpec(
            uri="cu://metrics/summary",
            name="Token Telemetry Summary",
            description="Token consumption, vision tile savings, and per-tool breakdown across MCP & CLI calls.",
            mime_type="application/json",
            reader=_read_metrics_summary,
        )
    )
    registry.register_resource(
        ResourceSpec(
            uri="cu://metrics/dashboard",
            name="Offline Token Telemetry HTML Dashboard",
            description="Self-contained interactive offline HTML dashboard tracking token usage and savings.",
            mime_type="text/html",
            reader=_read_metrics_dashboard,
        )
    )
    registry.register_resource(
        ResourceSpec(
            uri="cu://audit/recent",
            name="Recent WORM Audit Entries",
            description="Latest 50 tamper-evident SQLite WORM audit entries.",
            mime_type="application/json",
            reader=_read_audit_recent,
        )
    )
