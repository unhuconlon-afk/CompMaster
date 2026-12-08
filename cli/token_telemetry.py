"""Token Telemetry & Self-Contained Offline Dashboard for Local-First Computer Use."""

from __future__ import annotations

import html
import json
import math
from pathlib import Path
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

METRICS_FILENAME = "token_metrics.jsonl"
DASHBOARD_FILENAME = "token_dashboard.html"
MAX_METRICS_LINES = 5000
TRIM_KEEP_LINES = 4000
FULLSCREEN_BASELINE_IMAGE_TOKENS = 1105  # 1920x1080 tile-based vision estimate

_WRITE_LOCK = threading.Lock()


def estimate_text_tokens(text: Optional[str]) -> int:
    """Estimate LLM token count for UTF-8 text (ASCII ~4 chars/tok, non-ASCII/Vietnamese ~0.75 tok/char)."""
    if not text:
        return 0
    s = str(text)
    if not s:
        return 0
    ascii_chars = sum(1 for ch in s if ord(ch) < 128)
    non_ascii_chars = len(s) - ascii_chars
    est = math.ceil(ascii_chars / 4.0 + non_ascii_chars * 0.75)
    return max(1, est)


def estimate_image_tokens(width: int, height: int) -> int:
    """Standard 512px tile-based vision token estimator (85 + 170 * tiles_x * tiles_y)."""
    w = max(0, int(width or 0))
    h = max(0, int(height or 0))
    if w <= 0 or h <= 0:
        return 0
    # Fit within 2048x2048 bounding box
    if max(w, h) > 2048:
        scale = 2048.0 / max(w, h)
        w = max(1, int(round(w * scale)))
        h = max(1, int(round(h * scale)))
    # Scale shortest side to <= 768 if larger (standard high-detail tiling)
    if min(w, h) > 768:
        scale = 768.0 / min(w, h)
        w = max(1, int(round(w * scale)))
        h = max(1, int(round(h * scale)))
    tiles_x = max(1, math.ceil(w / 512.0))
    tiles_y = max(1, math.ceil(h / 512.0))
    return 85 + 170 * tiles_x * tiles_y


def estimate_saved_tokens(
    tool_name: str,
    args_obj: Any,
    output_tokens: int,
    image_tokens: int,
    result_obj: Optional[Dict[str, Any]] = None,
) -> int:
    """Estimate tokens saved compared to a naive full-screen screenshot-driven computer-use loop."""
    t = (tool_name or "").strip().lower()
    args = args_obj if isinstance(args_obj, dict) else {}
    res = result_obj if isinstance(result_obj, dict) else {}

    if t in {"cu_skill", "skill"}:
        if str(args.get("action") or "").lower() == "run" and res.get("ok"):
            steps = int(res.get("stepCount") or len(res.get("steps") or []) or 1)
            return max(0, steps * 1500 - output_tokens)
        return 0

    if t in {"cu_state", "state"}:
        if image_tokens > 0:
            return max(0, FULLSCREEN_BASELINE_IMAGE_TOKENS - image_tokens)
        # Compact UIA text snapshot avoids sending a full-screen screenshot (~1105 image tokens)
        return max(0, FULLSCREEN_BASELINE_IMAGE_TOKENS - output_tokens)

    if t in {"cu_crop", "crop"}:
        if image_tokens > 0:
            return max(0, FULLSCREEN_BASELINE_IMAGE_TOKENS - image_tokens)
        return 0

    if t in {"cu_batch", "batch"}:
        completed = int(res.get("completed_steps") or len(args.get("actions") or []) or 1)
        return max(0, completed * 600 - output_tokens)

    if t in {"cu_act", "act", "cu_mouse", "mouse", "cu_key", "key", "cu_launch", "launch"}:
        # Avoids extra visual verification round-trip (~350 tokens) when atomic action returns structured diff
        return max(0, 350 - output_tokens) if res.get("ok", True) else 0

    return 0


def _metrics_path(state_dir: Path) -> Path:
    return Path(state_dir) / METRICS_FILENAME


def record_token_event(
    state_dir: Path,
    source: str,
    tool: str,
    args_obj: Any,
    response_text: str,
    ok: bool,
    status: str,
    elapsed_ms: float,
    image_dims: Optional[Tuple[int, int]] = None,
    result_obj: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Append a token usage record to <state_dir>/token_metrics.jsonl (fail-safe)."""
    try:
        sd = Path(state_dir)
        sd.mkdir(parents=True, exist_ok=True)
        path = _metrics_path(sd)

        args_str = json.dumps(args_obj, ensure_ascii=False, separators=(",", ":")) if args_obj is not None else ""
        in_tok = estimate_text_tokens(args_str)
        out_tok = estimate_text_tokens(response_text)
        img_tok = estimate_image_tokens(image_dims[0], image_dims[1]) if image_dims else 0
        total_tok = in_tok + out_tok + img_tok
        saved_tok = estimate_saved_tokens(tool, args_obj, out_tok, img_tok, result_obj=result_obj)

        entry = {
            "tsMs": int(time.time() * 1000),
            "source": str(source or "mcp"),
            "tool": str(tool or "unknown"),
            "ok": bool(ok),
            "status": str(status or ("OK" if ok else "ERROR")),
            "elapsedMs": round(float(elapsed_ms or 0.0), 2),
            "inputTokens": in_tok,
            "outputTokens": out_tok,
            "imageTokens": img_tok,
            "totalTokens": total_tok,
            "savedTokensEst": saved_tok,
        }

        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
        with _WRITE_LOCK:
            with path.open("a", encoding="utf-8") as f:
                f.write(line)
            _rotate_if_needed(path)
        try:
            render_dashboard_html(sd)
        except Exception:
            pass
        return entry
    except Exception:
        return None


def _rotate_if_needed(path: Path) -> None:
    try:
        if not path.exists() or path.stat().st_size < 512 * 1024:
            return
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if len(lines) > MAX_METRICS_LINES:
            kept = lines[-TRIM_KEEP_LINES:]
            tmp = path.with_suffix(".jsonl.tmp")
            tmp.write_text("\n".join(kept) + "\n", encoding="utf-8")
            tmp.replace(path)
    except Exception:
        pass


def load_events(state_dir: Path, since_hours: Optional[float] = None) -> List[Dict[str, Any]]:
    path = _metrics_path(Path(state_dir))
    if not path.exists():
        return []
    cutoff_ms: Optional[int] = None
    if since_hours is not None and since_hours > 0:
        cutoff_ms = int((time.time() - float(since_hours) * 3600.0) * 1000)

    events: List[Dict[str, Any]] = []
    try:
        for raw in path.read_text(encoding="utf-8-sig", errors="ignore").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                ev = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue
            if cutoff_ms is not None and int(ev.get("tsMs") or 0) < cutoff_ms:
                continue
            events.append(ev)
    except OSError:
        return []
    return events


def summarize_metrics(
    state_dir: Path,
    limit: int = 100,
    since_hours: Optional[float] = None,
) -> Dict[str, Any]:
    """Compute aggregated token usage & savings statistics."""
    sd = Path(state_dir)
    events = load_events(sd, since_hours=since_hours)

    total_in = 0
    total_out = 0
    total_img = 0
    total_tok = 0
    total_saved = 0
    by_tool: Dict[str, Dict[str, Any]] = {}

    for ev in events:
        t = str(ev.get("tool") or "unknown")
        i_t = int(ev.get("inputTokens") or 0)
        o_t = int(ev.get("outputTokens") or 0)
        im_t = int(ev.get("imageTokens") or 0)
        tot = int(ev.get("totalTokens") or (i_t + o_t + im_t))
        sav = int(ev.get("savedTokensEst") or 0)
        el = float(ev.get("elapsedMs") or 0.0)

        total_in += i_t
        total_out += o_t
        total_img += im_t
        total_tok += tot
        total_saved += sav

        bt = by_tool.setdefault(
            t,
            {
                "calls": 0,
                "okCalls": 0,
                "inputTokens": 0,
                "outputTokens": 0,
                "imageTokens": 0,
                "totalTokens": 0,
                "savedTokensEst": 0,
                "avgTokens": 0.0,
                "avgElapsedMs": 0.0,
                "_sumMs": 0.0,
            },
        )
        bt["calls"] += 1
        if ev.get("ok"):
            bt["okCalls"] += 1
        bt["inputTokens"] += i_t
        bt["outputTokens"] += o_t
        bt["imageTokens"] += im_t
        bt["totalTokens"] += tot
        bt["savedTokensEst"] += sav
        bt["_sumMs"] += el

    for bt in by_tool.values():
        c = max(1, bt["calls"])
        bt["avgTokens"] = round(bt["totalTokens"] / c, 1)
        bt["avgElapsedMs"] = round(bt["_sumMs"] / c, 1)
        bt.pop("_sumMs", None)

    denom = total_tok + total_saved
    savings_pct = round((total_saved / denom) * 100.0, 1) if denom > 0 else 0.0
    lim = max(1, min(1000, int(limit or 100)))

    return {
        "ok": True,
        "metricsPath": str(_metrics_path(sd)),
        "totalCalls": len(events),
        "totalInputTokens": total_in,
        "totalOutputTokens": total_out,
        "totalImageTokens": total_img,
        "totalTokens": total_tok,
        "totalSavedTokensEst": total_saved,
        "savingsPct": savings_pct,
        "byTool": by_tool,
        "recentEvents": events[-lim:],
    }


def compact_summary(state_dir: Path) -> Dict[str, Any]:
    s = summarize_metrics(state_dir, limit=1)
    return {
        "totalCalls": s["totalCalls"],
        "totalTokens": s["totalTokens"],
        "totalImageTokens": s["totalImageTokens"],
        "totalSavedTokensEst": s["totalSavedTokensEst"],
        "savingsPct": s["savingsPct"],
    }


def reset_metrics(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    path = _metrics_path(sd)
    with _WRITE_LOCK:
        if path.exists():
            path.unlink()
    try:
        render_dashboard_html(sd)
    except Exception:
        pass
    return {"ok": True, "status": "METRICS_RESET", "metricsPath": str(path)}


def _build_timeline_svg(events: List[Dict[str, Any]]) -> str:
    slice_ev = events[-40:]
    if not slice_ev:
        return '<div class="empty">Chưa có dữ liệu lệnh cu_* nào. Hãy chạy /computer-use để bắt đầu ghi nhận.</div>'

    w, h = 860, 220
    pad_l, pad_r, pad_t, pad_b = 48, 16, 18, 28
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b
    max_val = max(
        100,
        max(int(e.get("totalTokens") or 0) + int(e.get("savedTokensEst") or 0) for e in slice_ev),
    )

    n = len(slice_ev)
    slot = plot_w / max(1, n)
    bar_w = max(4.0, min(22.0, slot * 0.68))

    bars: List[str] = []
    # Horizontal gridlines
    for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
        y = pad_t + plot_h * (1.0 - frac)
        val = int(round(max_val * frac))
        bars.append(
            f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w - pad_r}" y2="{y:.1f}" stroke="#273244" stroke-dasharray="3 3" />'
            f'<text x="{pad_l - 8}" y="{y + 4:.1f}" text-anchor="end" fill="#8fa0b8" font-size="10">{val}</text>'
        )

    for idx, ev in enumerate(slice_ev):
        tot = int(ev.get("totalTokens") or 0)
        sav = int(ev.get("savedTokensEst") or 0)
        x = pad_l + idx * slot + (slot - bar_w) * 0.5
        h_tot = (tot / max_val) * plot_h
        h_sav = (sav / max_val) * plot_h
        y_tot = pad_t + plot_h - h_tot
        y_sav = y_tot - h_sav
        tool_esc = html.escape(str(ev.get("tool") or ""))
        tip = f"#{idx + 1} {tool_esc}: {tot} tok dùng | {sav} tok tiết kiệm"
        bars.append(
            f'<g><title>{tip}</title>'
            f'<rect x="{x:.1f}" y="{y_sav:.1f}" width="{bar_w:.1f}" height="{max(0.0, h_sav):.1f}" rx="2" fill="#10b981" opacity="0.45" />'
            f'<rect x="{x:.1f}" y="{y_tot:.1f}" width="{bar_w:.1f}" height="{max(1.0, h_tot):.1f}" rx="2" fill="#38bdf8" />'
            f'</g>'
        )

    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" aria-label="Token Timeline">'
        + "".join(bars)
        + "</svg>"
    )


def _build_tool_bars_html(by_tool: Dict[str, Dict[str, Any]]) -> str:
    if not by_tool:
        return '<div class="empty">Chưa có thống kê theo tool.</div>'
    ordered = sorted(by_tool.items(), key=lambda kv: kv[1]["totalTokens"], reverse=True)
    max_tok = max(1, ordered[0][1]["totalTokens"])
    rows: List[str] = []
    for name, st in ordered:
        pct = min(100.0, (st["totalTokens"] / max_tok) * 100.0)
        rows.append(
            f'<div class="tbar-row">'
            f'<div class="tbar-head"><span><code>{html.escape(name)}</code> ({st["calls"]} lần)</span>'
            f'<span><strong>{st["totalTokens"]:,}</strong> tok · tiết kiệm <em class="green">{st["savedTokensEst"]:,}</em></span></div>'
            f'<div class="tbar-track"><div class="tbar-fill" style="width:{pct:.1f}%"></div></div>'
            f'</div>'
        )
    return "".join(rows)


def render_dashboard_html(
    state_dir: Path,
    out_path: Optional[Path] = None,
    limit: int = 120,
    since_hours: Optional[float] = None,
) -> Dict[str, Any]:
    """Generate a self-contained offline HTML dashboard for Token Telemetry."""
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    summary = summarize_metrics(sd, limit=limit, since_hours=since_hours)
    target = Path(out_path) if out_path else (sd / DASHBOARD_FILENAME)
    target.parent.mkdir(parents=True, exist_ok=True)

    timeline_svg = _build_timeline_svg(summary["recentEvents"])
    tool_bars = _build_tool_bars_html(summary["byTool"])

    table_rows: List[str] = []
    for ev in reversed(summary["recentEvents"]):
        ts_s = time.strftime("%H:%M:%S", time.localtime((ev.get("tsMs") or 0) / 1000.0))
        ok_cls = "badge-ok" if ev.get("ok") else "badge-err"
        table_rows.append(
            f'<tr>'
            f'<td>{ts_s}</td>'
            f'<td><code>{html.escape(str(ev.get("tool") or ""))}</code></td>'
            f'<td><span class="badge {ok_cls}">{html.escape(str(ev.get("status") or ""))}</span></td>'
            f'<td class="num">{float(ev.get("elapsedMs") or 0):.1f} ms</td>'
            f'<td class="num">{int(ev.get("inputTokens") or 0):,}</td>'
            f'<td class="num">{int(ev.get("outputTokens") or 0):,}</td>'
            f'<td class="num">{int(ev.get("imageTokens") or 0):,}</td>'
            f'<td class="num"><strong>{int(ev.get("totalTokens") or 0):,}</strong></td>'
            f'<td class="num green">+{int(ev.get("savedTokensEst") or 0):,}</td>'
            f'</tr>'
        )

    rows_html = "".join(table_rows) if table_rows else '<tr><td colspan="9" class="empty">Chưa có bản ghi nào.</td></tr>'
    gen_at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())

    doc = f"""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Local-First Computer Use — Token Telemetry Dashboard</title>
<style>
  :root {{ --bg:#0b1120; --card:#111a2e; --border:#1f2d45; --fg:#e2e8f0; --muted:#94a3b8; --blue:#38bdf8; --green:#10b981; --red:#f87171; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--fg); font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }}
  .wrap {{ max-width:1120px; margin:0 auto; }}
  h1 {{ margin:0 0 4px; font-size:22px; }}
  .sub {{ color:var(--muted); font-size:13px; margin-bottom:20px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; margin-bottom:20px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }}
  .kpi-label {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.05em; }}
  .kpi-val {{ font-size:28px; font-weight:700; margin-top:6px; }}
  .kpi-sub {{ color:var(--muted); font-size:12px; margin-top:4px; }}
  .blue {{ color:var(--blue); }} .green {{ color:var(--green); }}
  .grid2 {{ display:grid; grid-template-columns:1.5fr 1fr; gap:16px; margin-bottom:20px; }}
  @media (max-width:860px) {{ .grid2 {{ grid-template-columns:1fr; }} }}
  .card h2 {{ margin:0 0 12px; font-size:15px; display:flex; justify-content:space-between; align-items:center; }}
  .legend {{ font-size:12px; color:var(--muted); font-weight:400; }}
  .dot {{ display:inline-block; width:10px; height:10px; border-radius:2px; margin-right:4px; vertical-align:middle; }}
  .tbar-row {{ margin-bottom:10px; }}
  .tbar-head {{ display:flex; justify-content:space-between; font-size:12px; margin-bottom:4px; }}
  .tbar-track {{ height:8px; background:#1e293b; border-radius:999px; overflow:hidden; }}
  .tbar-fill {{ height:100%; background:linear-gradient(90deg,#0284c7,#38bdf8); border-radius:999px; }}
  .filter {{ width:240px; padding:6px 10px; border-radius:8px; border:1px solid var(--border); background:#0f172a; color:var(--fg); font-size:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  th, td {{ padding:8px 10px; border-bottom:1px solid var(--border); text-align:left; }}
  th {{ color:var(--muted); font-weight:600; }}
  .num {{ text-align:right; font-variant-numeric:tabular-nums; }}
  .badge {{ padding:2px 7px; border-radius:999px; font-size:11px; font-weight:600; }}
  .badge-ok {{ background:rgba(16,185,129,.16); color:var(--green); }}
  .badge-err {{ background:rgba(248,113,113,.16); color:var(--red); }}
  .empty {{ color:var(--muted); padding:20px; text-align:center; font-size:13px; }}
  code {{ background:#1e293b; padding:2px 5px; border-radius:5px; font-size:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
    <div>
      <h1>Local-First Computer Use — Token Telemetry</h1>
      <div class="sub">Cập nhật lúc {gen_at} · Dữ liệu đo tại <code>{html.escape(summary["metricsPath"])}</code> (100% offline, tự động cập nhật sau mỗi lệnh)</div>
    </div>
    <label style="font-size:12.5px;color:var(--muted);display:flex;align-items:center;gap:6px;cursor:pointer;user-select:none">
      <input type="checkbox" id="autoRefresh" checked /> Tự động cập nhật (3s)
    </label>
  </div>

  <div class="kpis">
    <div class="card">
      <div class="kpi-label">Tổng Token Tiêu Thụ</div>
      <div class="kpi-val blue">{summary["totalTokens"]:,}</div>
      <div class="kpi-sub">In: {summary["totalInputTokens"]:,} · Out: {summary["totalOutputTokens"]:,} · Img: {summary["totalImageTokens"]:,}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Tiết Kiệm Ước Tính</div>
      <div class="kpi-val green">{summary["totalSavedTokensEst"]:,}</div>
      <div class="kpi-sub">Giảm ~{summary["savingsPct"]}% so với vòng lặp chụp full-screen</div>
    </div>
    <div class="card">
      <div class="kpi-label">Tổng Số Lệnh cu_*</div>
      <div class="kpi-val">{summary["totalCalls"]:,}</div>
      <div class="kpi-sub">Trung bình {round(summary["totalTokens"] / max(1, summary["totalCalls"]), 1)} tok/lệnh</div>
    </div>
    <div class="card">
      <div class="kpi-label">Image Tokens (Vision/ROI)</div>
      <div class="kpi-val">{summary["totalImageTokens"]:,}</div>
      <div class="kpi-sub">Baseline 1 ảnh 1080p = {FULLSCREEN_BASELINE_IMAGE_TOKENS:,} tok</div>
    </div>
  </div>

  <div class="grid2">
    <div class="card">
      <h2>Timeline Token (40 lệnh gần nhất)
        <span class="legend"><span class="dot" style="background:#38bdf8"></span>Tiêu thụ &nbsp; <span class="dot" style="background:#10b981;opacity:.6"></span>Tiết kiệm</span>
      </h2>
      {timeline_svg}
    </div>
    <div class="card">
      <h2>Phân Bổ Theo Tool</h2>
      {tool_bars}
    </div>
  </div>

  <div class="card">
    <h2>Nhật Ký Lệnh Gần Nhất
      <input class="filter" id="q" type="text" placeholder="Lọc theo tên tool hoặc status..." oninput="filterRows()" />
    </h2>
    <div style="overflow-x:auto">
      <table id="tbl">
        <thead>
          <tr><th>Thời gian</th><th>Tool</th><th>Trạng thái</th><th class="num">Độ trễ</th><th class="num">In</th><th class="num">Out</th><th class="num">Img</th><th class="num">Tổng</th><th class="num">Tiết kiệm</th></tr>
        </thead>
        <tbody>{rows_html}</tbody>
      </table>
    </div>
  </div>
</div>
<script>
function filterRows() {{
  const q = (document.getElementById('q').value || '').toLowerCase();
  for (const tr of document.querySelectorAll('#tbl tbody tr')) {{
    tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  }}
}}
(function() {{
  const cb = document.getElementById('autoRefresh');
  const key = 'cu_token_dashboard_autorefresh';
  try {{
    const saved = localStorage.getItem(key);
    if (saved !== null) cb.checked = saved === '1';
    cb.addEventListener('change', () => localStorage.setItem(key, cb.checked ? '1' : '0'));
  }} catch (e) {{}}
  setInterval(() => {{
    const q = document.getElementById('q');
    const typing = q && (document.activeElement === q || (q.value && q.value.trim().length > 0));
    if (cb && cb.checked && !typing) window.location.reload();
  }}, 3000);
}})();
</script>
</body>
</html>
"""
    tmp_target = target.with_suffix(".html.tmp")
    tmp_target.write_text(doc, encoding="utf-8")
    tmp_target.replace(target)
    return {
        "ok": True,
        "status": "DASHBOARD_GENERATED",
        "dashboardPath": str(target),
        "totalCalls": summary["totalCalls"],
        "totalTokens": summary["totalTokens"],
        "totalSavedTokensEst": summary["totalSavedTokensEst"],
        "savingsPct": summary["savingsPct"],
    }
