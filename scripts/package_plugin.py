"""Clean Antigravity Plugin Packager & Validator (scripts/package_plugin.py)."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import zipfile
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent

ALLOWED_PLUGIN_JSON_KEYS = {
    "name",
    "displayName",
    "version",
    "description",
    "logo",
    "suggestedPrompts",
    "author",
    "homepage",
    "repository",
    "disabled",
}

FORBIDDEN_PATH_PARTS = {
    ".cu_state",
    "__pycache__",
    ".git",
    "dist",
    "obj",
}

FORBIDDEN_SUFFIXES = (".pyc", ".pyo", ".sqlite", ".sqlite-wal", ".sqlite-shm", ".tmp")
FORBIDDEN_FILENAMES = {"session.key", ".env", "worm_anchor.sha256", "daemon_audit.jsonl", "pip_session.json", "policy_profile.json", "watchdog.pid", "daemon.heartbeat", "token_metrics.jsonl", "token_dashboard.html", "control_center.json", "mcp_http.token"}


def _is_forbidden(rel: Path) -> bool:
    parts_low = {p.lower() for p in rel.parts}
    if parts_low & FORBIDDEN_PATH_PARTS:
        return True
    if "debug" in parts_low and "bin" in parts_low:
        return True
    name_low = rel.name.lower()
    if name_low in FORBIDDEN_FILENAMES or name_low.startswith(".env."):
        return True
    if any(name_low.endswith(suf) for suf in FORBIDDEN_SUFFIXES):
        return True
    return False


def validate_plugin_package(zip_path: Path) -> Dict[str, Any]:
    """Validate zip bundle contents, plugin.json schema, and zero secret/runtime leakage."""
    errors: List[str] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = [n.replace("\\", "/") for n in zf.namelist() if not n.endswith("/")]
        if not names:
            return {"ok": False, "errors": ["Empty zip archive."]}

        # Strip common top folder if present
        first_seg = names[0].split("/", 1)[0]
        rel_map = {}
        for n in names:
            rel = n.split("/", 1)[1] if "/" in n and n.startswith(first_seg + "/") else n
            rel_map[rel] = n

        required = [
            "plugin.json",
            "hooks.json",
            "mcp_config.json",
            "cu.cmd",
            "README.md",
            "assets/logo.svg",
            "rules/AGENTS.md",
            "skills/computer-use/SKILL.md",
            "cli/cu.py",
            "cli/token_telemetry.py",
            "hooks/pre_tool_guard.py",
            "cu_mcp/__init__.py",
            "cu_mcp/cli.py",
            "cu_mcp/control_center.py",
            "cu_mcp/protocol.py",
            "cu_mcp/lifecycle.py",
            "cu_mcp/registry.py",
            "cu_mcp/resources.py",
            "cu_mcp/prompts.py",
            "cu_mcp/setup_clients.py",
            "cu_mcp/transports/stdio.py",
            "cu_mcp/transports/http_local.py",
            "cu_mcp/backends/windows.py",
            "pyproject.toml",
            "cu-mcp.cmd",
            "mcp/server.py",
            "mcp/bootstrap.py",
            "browser-extension/manifest.json",
            "engine/CuEngine/bin/Release/net9.0-windows/CuEngine.exe",
            "engine/CuWatchdog/bin/Release/net9.0-windows/CuWatchdog.exe",
            "engine/CuTray/bin/Release/net9.0-windows/CuTray.exe",
        ]
        for req in required:
            if req not in rel_map:
                errors.append(f"Missing required plugin file: {req}")

        # Validate zero forbidden files inside package
        for rel_str in rel_map:
            if _is_forbidden(Path(rel_str)):
                errors.append(f"Forbidden runtime/secret file leaked into package: {rel_str}")

        # Validate plugin.json schema
        if "plugin.json" in rel_map:
            try:
                pj = json.loads(zf.read(rel_map["plugin.json"]).decode("utf-8-sig"))
                unknown = set(pj.keys()) - ALLOWED_PLUGIN_JSON_KEYS
                if unknown:
                    errors.append(f"Disallowed top-level plugin.json keys: {sorted(unknown)}")
                if not pj.get("name") or not pj.get("description"):
                    errors.append("plugin.json requires non-empty name and description.")
                logo = pj.get("logo")
                if logo and logo not in rel_map:
                    errors.append(f"plugin.json logo '{logo}' not bundled in archive.")
            except Exception as exc:
                errors.append(f"Invalid plugin.json: {exc}")

        # Validate mcp_config.json schema
        if "mcp_config.json" in rel_map:
            try:
                mc = json.loads(zf.read(rel_map["mcp_config.json"]).decode("utf-8-sig"))
                if not isinstance(mc.get("mcpServers"), dict) or not mc["mcpServers"]:
                    errors.append("mcp_config.json requires a non-empty mcpServers object.")
            except Exception as exc:
                errors.append(f"Invalid mcp_config.json: {exc}")

        # Validate rules/AGENTS.md has no YAML frontmatter
        if "rules/AGENTS.md" in rel_map:
            rules_txt = zf.read(rel_map["rules/AGENTS.md"]).decode("utf-8-sig").lstrip()
            if rules_txt.startswith("---"):
                errors.append("rules/AGENTS.md must be plain markdown without YAML frontmatter.")

    return {"ok": len(errors) == 0, "fileCount": len(names), "errors": errors}


def build_plugin_package(out_dir: Path, source_root: Path = ROOT_DIR) -> Dict[str, Any]:
    plugin_meta = json.loads((source_root / "plugin.json").read_text(encoding="utf-8-sig"))
    name = str(plugin_meta.get("name") or "local-computer-use")
    version = str(plugin_meta.get("version") or "1.0.0")
    bundle_name = f"{name}-v{version}"

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stage_dir = out_dir / bundle_name
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    root_files = ["plugin.json", "hooks.json", "mcp_config.json", "cu.cmd", "cu-mcp.cmd", "pyproject.toml", "README.md", "NuGet.Config"]
    for rf in root_files:
        src = source_root / rf
        if src.exists():
            shutil.copy2(src, stage_dir / rf)

    copy_dirs = ["assets", "rules", "skills", "hooks", "cli", "daemon", "cu_mcp", "mcp", "browser-extension", "scripts"]
    for dname in copy_dirs:
        src_dir = source_root / dname
        if not src_dir.exists():
            continue
        for fpath in src_dir.rglob("*"):
            if fpath.is_dir():
                continue
            rel = fpath.relative_to(source_root)
            if _is_forbidden(rel):
                continue
            dest = stage_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(fpath, dest)

    # Include CuEngine & CuWatchdog C# sources/csproj + Release build binaries (exclude obj/ & bin/Debug)
    for proj_name in ("CuEngine", "CuWatchdog", "CuTray"):
        engine_dir = source_root / "engine" / proj_name
        if not engine_dir.exists():
            continue
        for fpath in engine_dir.glob("*"):
            if fpath.is_file():
                rel = fpath.relative_to(source_root)
                if not _is_forbidden(rel):
                    dest = stage_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(fpath, dest)

        rel_bin = engine_dir / "bin" / "Release" / "net9.0-windows"
        if rel_bin.exists():
            for fpath in rel_bin.rglob("*"):
                if fpath.is_file():
                    rel = fpath.relative_to(source_root)
                    if not _is_forbidden(rel):
                        dest = stage_dir / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(fpath, dest)

    zip_path = out_dir / f"{bundle_name}.zip"
    if zip_path.exists():
        zip_path.unlink()

    sha_lines: List[str] = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(stage_dir.rglob("*")):
            if fpath.is_dir():
                continue
            arcname = f"{bundle_name}/{fpath.relative_to(stage_dir).as_posix()}"
            zf.write(fpath, arcname)
            digest = hashlib.sha256(fpath.read_bytes()).hexdigest()
            sha_lines.append(f"{digest}  {arcname}")

    zip_digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sha_lines.append(f"{zip_digest}  {zip_path.name}")
    sums_path = out_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    validation = validate_plugin_package(zip_path)
    return {
        "ok": validation["ok"],
        "bundleName": bundle_name,
        "stageDir": str(stage_dir),
        "zipPath": str(zip_path),
        "sumsPath": str(sums_path),
        "zipSha256": zip_digest,
        "validation": validation,
    }


def build_mcp_bundle(out_dir: Path, source_root: Path = ROOT_DIR) -> Dict[str, Any]:
    """Build standalone Universal MCP distribution archive (`local-computer-use-mcp-vX.Y.Z.zip`)."""
    plugin_meta = json.loads((source_root / "plugin.json").read_text(encoding="utf-8-sig"))
    version = str(plugin_meta.get("version") or "2.0.0")
    bundle_name = f"local-computer-use-mcp-v{version}"

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stage_dir = out_dir / bundle_name
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    for rf in ["pyproject.toml", "cu-mcp.cmd", "cu.cmd", "README.md", "NuGet.Config"]:
        src = source_root / rf
        if src.exists():
            shutil.copy2(src, stage_dir / rf)

    for dname in ["cu_mcp", "cli", "daemon", "hooks", "mcp", "browser-extension", "scripts"]:
        src_dir = source_root / dname
        if not src_dir.exists():
            continue
        for fpath in src_dir.rglob("*"):
            if fpath.is_dir():
                continue
            rel = fpath.relative_to(source_root)
            if _is_forbidden(rel):
                continue
            dest = stage_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(fpath, dest)

    for proj_name in ("CuEngine", "CuWatchdog", "CuTray"):
        engine_dir = source_root / "engine" / proj_name
        if not engine_dir.exists():
            continue
        for fpath in engine_dir.glob("*"):
            if fpath.is_file():
                rel = fpath.relative_to(source_root)
                if not _is_forbidden(rel):
                    dest = stage_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(fpath, dest)
        rel_bin = engine_dir / "bin" / "Release" / "net9.0-windows"
        if rel_bin.exists():
            for fpath in rel_bin.rglob("*"):
                if fpath.is_file():
                    rel = fpath.relative_to(source_root)
                    if not _is_forbidden(rel):
                        dest = stage_dir / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(fpath, dest)

    zip_path = out_dir / f"{bundle_name}.zip"
    if zip_path.exists():
        zip_path.unlink()

    sha_lines: List[str] = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(stage_dir.rglob("*")):
            if fpath.is_dir():
                continue
            arcname = f"{bundle_name}/{fpath.relative_to(stage_dir).as_posix()}"
            zf.write(fpath, arcname)
            digest = hashlib.sha256(fpath.read_bytes()).hexdigest()
            sha_lines.append(f"{digest}  {arcname}")

    zip_digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    errors: List[str] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = [n.replace("\\", "/") for n in zf.namelist() if not n.endswith("/")]
        rels = {n.split("/", 1)[1] if "/" in n else n for n in names}
        for req in (
            "pyproject.toml",
            "cu-mcp.cmd",
            "cu_mcp/cli.py",
            "cu_mcp/control_center.py",
            "cu_mcp/protocol.py",
            "engine/CuEngine/bin/Release/net9.0-windows/CuEngine.exe",
            "engine/CuTray/bin/Release/net9.0-windows/CuTray.exe",
        ):
            if req not in rels:
                errors.append(f"Missing required standalone MCP file: {req}")
        for r in rels:
            if _is_forbidden(Path(r)):
                errors.append(f"Forbidden file leaked into MCP package: {r}")

    return {
        "ok": len(errors) == 0,
        "bundleName": bundle_name,
        "stageDir": str(stage_dir),
        "zipPath": str(zip_path),
        "zipSha256": zip_digest,
        "validation": {"ok": len(errors) == 0, "fileCount": len(names), "errors": errors},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Package Local-First Computer Use Antigravity Plugin & Standalone Universal MCP")
    parser.add_argument("--out-dir", default=str(ROOT_DIR / "dist"))
    parser.add_argument("--target", choices=["antigravity", "mcp", "all"], default="antigravity")
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    if args.target == "antigravity":
        res = build_plugin_package(out_dir)
    elif args.target == "mcp":
        res = build_mcp_bundle(out_dir)
    else:
        res_ag = build_plugin_package(out_dir)
        res_mcp = build_mcp_bundle(out_dir)
        res = {
            "ok": bool(res_ag.get("ok") and res_mcp.get("ok")),
            "antigravity": res_ag,
            "mcp": res_mcp,
        }
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
