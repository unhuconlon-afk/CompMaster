#!/usr/bin/env python3
"""
benchmarks/run_phase0.py
Runs CuEngine.exe bench-phase0, validates metrics, parses benchmarks/tasks_20.yaml,
and writes benchmarks/phase0_results.json. Stdlib only.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Minimal stdlib YAML parser (matching test_phase0_phase1.py parse_yaml_stdlib)
# ---------------------------------------------------------------------------
def _parse_scalar(val: str):
    s = val.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~"}:
        return None
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    return s

def _strip_yaml_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line

_BLOCK_SCALAR_RE = re.compile(r"^(?:[|>][+-]?\d*|[|>]\d*[+-]?)$")

def parse_yaml_stdlib(text: str):
    raw_lines = text.splitlines()
    first_idx = 0
    while first_idx < len(raw_lines):
        s = raw_lines[first_idx].strip()
        if not s or s.startswith("#") or s in {"---", "..."}:
            first_idx += 1
        else:
            break
    if first_idx >= len(raw_lines):
        return {}

    leading_stripped = "\n".join(raw_lines[first_idx:]).strip()
    if leading_stripped[0] in "{[":
        return json.loads(leading_stripped)

    tokens = []
    i = 0
    while i < len(raw_lines):
        cleaned = _strip_yaml_comment(raw_lines[i]).rstrip()
        if not cleaned.strip() or cleaned.strip() in {"---", "..."}:
            i += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        content = cleaned.lstrip(" ")
        tokens.append((indent, content, None))
        i += 1

    def parse_block(pos: int, min_indent: int):
        if pos >= len(tokens):
            return None, pos
        indent, content, _ = tokens[pos]
        if content.startswith("- ") or content == "-":
            items = []
            while pos < len(tokens) and tokens[pos][0] == indent and (
                tokens[pos][1].startswith("- ") or tokens[pos][1] == "-"
            ):
                item_text = tokens[pos][1][1:].strip()
                pos += 1
                if not item_text:
                    val, pos = parse_block(pos, indent + 1)
                    items.append(val)
                elif ":" in item_text and not item_text.startswith(('"', "'", "{", "[")):
                    k, v = item_text.split(":", 1)
                    obj = {}
                    v_s = v.strip()
                    if v_s:
                        obj[k.strip()] = _parse_scalar(v_s)
                    else:
                        sub_val, pos = parse_block(pos, indent + 2)
                        obj[k.strip()] = sub_val
                    while pos < len(tokens) and tokens[pos][0] > indent:
                        sub_ind, sub_txt, _ = tokens[pos]
                        if sub_txt.startswith("- ") or ":" not in sub_txt:
                            break
                        sk, sv = sub_txt.split(":", 1)
                        pos += 1
                        if sv.strip():
                            obj[sk.strip()] = _parse_scalar(sv.strip())
                        else:
                            nested, pos = parse_block(pos, sub_ind + 1)
                            obj[sk.strip()] = nested
                    items.append(obj)
                else:
                    items.append(_parse_scalar(item_text))
            return items, pos

        mapping = {}
        while pos < len(tokens) and tokens[pos][0] >= min_indent:
            cur_ind, cur_txt, _ = tokens[pos]
            if cur_ind != indent or cur_txt.startswith("- "):
                break
            if ":" not in cur_txt:
                break
            k, v = cur_txt.split(":", 1)
            pos += 1
            v_s = v.strip()
            if v_s:
                mapping[k.strip()] = _parse_scalar(v_s)
            else:
                if pos < len(tokens) and tokens[pos][0] > cur_ind:
                    nested, pos = parse_block(pos, cur_ind + 1)
                    mapping[k.strip()] = nested
                elif pos < len(tokens) and tokens[pos][0] == cur_ind and tokens[pos][1].startswith("- "):
                    nested, pos = parse_block(pos, cur_ind)
                    mapping[k.strip()] = nested
                else:
                    mapping[k.strip()] = {}
        return mapping, pos

    parsed, _ = parse_block(0, 0)
    return parsed

def main():
    script_dir = Path(__file__).resolve().parent
    root_dir = script_dir.parent

    engine_exe = root_dir / "engine" / "CuEngine" / "bin" / "Release" / "net9.0-windows" / "CuEngine.exe"
    if not engine_exe.exists():
        # Fallback search
        found = list(root_dir.glob("**/CuEngine.exe"))
        if found:
            engine_exe = found[0]
        else:
            print(f"Error: CuEngine.exe not found at {engine_exe}", file=sys.stderr)
            sys.exit(1)

    print(f"Running engine benchmark: {engine_exe}")
    proc = subprocess.run(
        [str(engine_exe), "bench-phase0", "--nodes", "15", "--iterations", "2"],
        cwd=str(root_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    if proc.returncode != 0:
        print(f"Engine bench-phase0 failed (code {proc.returncode}):\n{proc.stderr}", file=sys.stderr)
        sys.exit(proc.returncode)

    try:
        report = json.loads(proc.stdout)
    except Exception as e:
        print(f"Failed to parse engine JSON output: {e}\nOutput was:\n{proc.stdout}", file=sys.stderr)
        sys.exit(1)

    # Validate gates & metrics (checking presence and positivity, matching test suite expectations)
    assert report.get("dpiAwarenessV2") is True, f"Gate failed: dpiAwarenessV2 != True ({report})"
    assert report.get("noiseReductionPct", 0) > 0.0, f"Gate failed: noiseReductionPct <= 0 ({report})"
    assert report.get("warmP95Ms", 0) > 0.0, f"Gate failed: warmP95Ms <= 0 ({report})"

    for stat_key in ("uia2Uncached", "uia2Cached", "uia3Mta", "uia3Sta"):
        assert stat_key in report, f"Missing stat key {stat_key}"

    for k in ("coldFirstScanMs", "warmP50Ms", "warmP95Ms"):
        assert k in report, f"Missing metric {k}"

    # Parse benchmarks/tasks_20.yaml
    yaml_path = script_dir / "tasks_20.yaml"
    if not yaml_path.exists():
        print(f"Error: {yaml_path} not found", file=sys.stderr)
        sys.exit(1)

    parsed_yaml = parse_yaml_stdlib(yaml_path.read_text(encoding="utf-8"))
    tasks = parsed_yaml.get("tasks", []) if isinstance(parsed_yaml, dict) else parsed_yaml
    if not isinstance(tasks, list):
        tasks = []

    expected_cats = {"win32_office", "electron", "authenticated_web", "canvas_unlabeled"}
    counts = {c: 0 for c in expected_cats}
    for t in tasks:
        c = t.get("category")
        if c in counts:
            counts[c] += 1

    print(f"Parsed {len(tasks)} tasks across categories: {counts}")
    assert len(tasks) == 20, f"Expected exactly 20 tasks, got {len(tasks)}"
    for cat, cnt in counts.items():
        assert cnt == 5, f"Category {cat} has {cnt} tasks, expected 5"

    # Construct final results payload
    results_payload = {
        "benchmark": report,
        "task_summary": {
            "total_tasks": len(tasks),
            "categories": counts,
            "tasks": tasks
        }
    }

    results_path = script_dir / "phase0_results.json"
    results_path.write_text(json.dumps(results_payload, indent=2), encoding="utf-8")
    print(f"Successfully wrote results to {results_path}")
    print("Phase 0 benchmark & task validation completed successfully.")

if __name__ == "__main__":
    main()
