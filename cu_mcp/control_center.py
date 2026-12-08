"""Single-Page Live Local Control Center web app & localhost API (`cu_mcp.control_center`)."""

from __future__ import annotations

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.request

from cu_mcp import __version__, lifecycle
from cu_mcp.paths import ROOT_DIR, ensure_sys_paths
from cu_mcp.transports.http_local import is_allowed_origin

ensure_sys_paths()

from audit_worm import WormAuditLog  # noqa: E402
from daemon.tier1_browser.human_takeover import clear_paused_for_human, get_paused_for_human  # noqa: E402
from policy_profile import load_policy_profile, write_local_policy_profile  # noqa: E402
from token_telemetry import reset_metrics, summarize_metrics  # noqa: E402

DEFAULT_CONTROL_CENTER_PORT = 38452
CONTROL_CENTER_INFO_FILE = "control_center.json"
_MAX_BODY_BYTES = 256 * 1024


def _build_unified_log(metrics: Dict[str, Any], audit_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    for ev in metrics.get("recentEvents") or []:
        ts_ms = int(ev.get("tsMs") or 0)
        items.append(
            {
                "tsMs": ts_ms,
                "kind": "tool",
                "level": "",
                "source": str(ev.get("source") or "mcp"),
                "tool": str(ev.get("tool") or ""),
                "target": "",
                "status": str(ev.get("status") or ("OK" if ev.get("ok") else "ERROR")),
                "ok": bool(ev.get("ok", True)),
                "elapsedMs": float(ev.get("elapsedMs") or 0.0),
                "totalTokens": int(ev.get("totalTokens") or 0),
                "savedTokensEst": int(ev.get("savedTokensEst") or 0),
                "imageTokens": int(ev.get("imageTokens") or 0),
                "detail": "",
            }
        )

    for row in audit_rows or []:
        ts_ms = int(round(float(row.get("ts") or 0.0) * 1000))
        lvl = str(row.get("level") or "L0")
        status = str(row.get("status") or "OK")
        is_blocked = any(k in status.upper() for k in ("DENIED", "HALTED", "KILLED", "LOCKED", "ERROR", "VIOLATION"))
        det = row.get("details")
        det_str = json.dumps(det, ensure_ascii=False) if isinstance(det, dict) and det else ""
        if len(det_str) > 120:
            det_str = det_str[:117] + "..."
        items.append(
            {
                "tsMs": ts_ms,
                "kind": "policy",
                "level": lvl,
                "source": str(row.get("actor") or "audit"),
                "tool": str(row.get("action") or ""),
                "target": str(row.get("target") or ""),
                "status": status,
                "ok": not is_blocked,
                "elapsedMs": 0.0,
                "totalTokens": 0,
                "savedTokensEst": 0,
                "imageTokens": 0,
                "detail": det_str,
            }
        )

    items.sort(key=lambda x: x["tsMs"], reverse=True)
    return items[:120]


def collect_control_center_state(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    ping_res = lifecycle._ping_daemon(sd, timeout_s=0.35)
    profile = load_policy_profile(sd)
    kf = sd / "KILL_SWITCH"
    kill_info: Any = None
    if kf.exists():
        raw_k = kf.read_text(encoding="utf-8-sig").strip()
        try:
            kill_info = json.loads(raw_k)
        except Exception:
            kill_info = {"source": "legacy", "raw": raw_k}

    wd_pid_f = sd / "watchdog.pid"
    dm_pid_f = sd / "daemon.pid"
    wd_pid = None
    dm_pid = None
    try:
        if wd_pid_f.exists():
            wd_pid = int(wd_pid_f.read_text(encoding="utf-8-sig").strip())
    except Exception:
        pass
    try:
        if dm_pid_f.exists():
            dm_pid = int(dm_pid_f.read_text(encoding="utf-8-sig").strip())
    except Exception:
        pass

    live_leases = lifecycle.list_live_client_leases(sd, prune_dead=True)
    metrics = summarize_metrics(sd, limit=80)
    try:
        audit_recent = WormAuditLog(sd).list_recent(limit=60)
    except Exception:
        audit_recent = []

    return {
        "ok": True,
        "version": __version__,
        "tsMs": int(time.time() * 1000),
        "stateDir": str(sd),
        "daemonRunning": ping_res is not None,
        "daemonInfo": ping_res,
        "watchdogPid": wd_pid,
        "daemonPid": dm_pid,
        "activeClients": len(live_leases),
        "clients": live_leases,
        "policyProfile": profile,
        "killSwitchActive": kf.exists(),
        "killSwitch": kill_info,
        "pausedForHuman": get_paused_for_human(sd),
        "metrics": metrics,
        "auditRecent": audit_recent,
        "unifiedLog": _build_unified_log(metrics, audit_recent),
    }


def _render_control_center_html(csrf_token: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Local-First Computer Use — Control Center</title>
<style>
  :root {{
    --bg:#0b1120; --panel:#111a2e; --panel2:#162238; --border:#24324d;
    --text:#e6edf7; --muted:#91a4be;
    --green:#22c55e; --amber:#f59e0b; --red:#ef4444; --blue:#38bdf8; --purple:#a78bfa;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }}
  .topbar {{
    position:sticky; top:0; z-index:20; background:rgba(11,17,32,0.95); backdrop-filter:blur(10px);
    border-bottom:1px solid var(--border); padding:14px 22px;
    display:flex; flex-wrap:wrap; gap:14px; align-items:center; justify-content:space-between;
  }}
  .brand {{ display:flex; align-items:center; gap:12px; }}
  .dot {{ width:12px; height:12px; border-radius:50%; background:var(--green); box-shadow:0 0 10px var(--green); flex-shrink:0; }}
  .dot.turbo {{ background:var(--amber); box-shadow:0 0 10px var(--amber); }}
  .dot.unrestricted {{ background:var(--red); box-shadow:0 0 12px var(--red); }}
  .dot.killed {{ background:#991b1b; box-shadow:0 0 14px var(--red); animation:pulse 1s infinite; }}
  @keyframes pulse {{ 0%,100% {{ opacity:1; }} 50% {{ opacity:0.35; }} }}
  .brand h1 {{ margin:0; font-size:17px; font-weight:700; letter-spacing:0.2px; }}
  .brand .sub {{ font-size:12px; color:var(--muted); margin-top:2px; }}
  .controls {{ display:flex; flex-wrap:wrap; align-items:center; gap:10px; }}
  .seg {{ display:inline-flex; background:#0c1425; border:1px solid var(--border); border-radius:10px; padding:3px; gap:3px; }}
  .seg button {{
    border:none; background:transparent; color:var(--muted); padding:7px 13px; border-radius:8px;
    font-size:13px; font-weight:600; cursor:pointer; transition:all .15s;
  }}
  .seg button:hover {{ color:var(--text); background:rgba(255,255,255,0.05); }}
  .seg button.active-strict {{ background:rgba(34,197,94,0.18); color:#86efac; box-shadow:inset 0 0 0 1px rgba(34,197,94,0.45); }}
  .seg button.active-turbo {{ background:rgba(245,158,11,0.2); color:#fcd34d; box-shadow:inset 0 0 0 1px rgba(245,158,11,0.5); }}
  .seg button.active-unrestricted {{ background:rgba(239,68,68,0.22); color:#fca5a5; box-shadow:inset 0 0 0 1px rgba(239,68,68,0.55); }}
  .countdown {{
    display:none; font-size:12px; font-weight:700; color:#fca5a5; background:rgba(239,68,68,0.16);
    border:1px solid rgba(239,68,68,0.45); padding:5px 10px; border-radius:999px; font-variant-numeric:tabular-nums;
  }}
  .btn-kill {{
    border:none; border-radius:10px; padding:9px 16px; font-size:13px; font-weight:700; cursor:pointer;
    background:#dc2626; color:#fff; box-shadow:0 2px 10px rgba(220,38,38,0.35); transition:all .15s;
  }}
  .btn-kill:hover {{ background:#b91c1c; }}
  .btn-kill.resume {{ background:#16a34a; box-shadow:0 2px 10px rgba(22,163,74,0.35); }}
  .btn-kill.resume:hover {{ background:#15803d; }}
  .banner {{
    display:none; padding:10px 22px; font-size:13px; font-weight:600; border-bottom:1px solid var(--border);
  }}
  .banner.warn-turbo {{ background:rgba(245,158,11,0.12); color:#fde68a; }}
  .banner.warn-unrestricted {{ background:rgba(239,68,68,0.15); color:#fecaca; }}
  .banner.warn-killed {{ background:rgba(220,38,38,0.25); color:#fee2e2; }}
  .wrap {{ max-width:1280px; margin:0 auto; padding:20px 22px 40px; }}
  .pills {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:16px; }}
  .pill {{
    font-size:12px; color:var(--muted); background:var(--panel); border:1px solid var(--border);
    padding:5px 10px; border-radius:999px; display:inline-flex; align-items:center; gap:6px;
  }}
  .pill b {{ color:var(--text); }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin-bottom:16px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:15px 16px; }}
  .kpi-lbl {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:0.4px; }}
  .kpi-val {{ font-size:26px; font-weight:700; margin-top:6px; font-variant-numeric:tabular-nums; }}
  .kpi-sub {{ font-size:12px; color:var(--muted); margin-top:3px; }}
  .c-green {{ color:var(--green); }} .c-blue {{ color:var(--blue); }} .c-amber {{ color:var(--amber); }} .c-purple {{ color:var(--purple); }}
  .grid2 {{ display:grid; grid-template-columns:2fr 1fr; gap:14px; margin-bottom:16px; }}
  @media (max-width:920px) {{ .grid2 {{ grid-template-columns:1fr; }} }}
  h2 {{ margin:0 0 12px; font-size:15px; display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; }}
  .bar-row {{ margin-bottom:10px; }}
  .bar-head {{ display:flex; justify-content:space-between; font-size:12px; margin-bottom:4px; }}
  .bar-track {{ height:8px; background:#1e293b; border-radius:999px; overflow:hidden; }}
  .bar-fill {{ height:100%; background:linear-gradient(90deg,var(--blue),var(--purple)); border-radius:999px; }}
  .toolbar {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; }}
  .filter-inp {{
    background:#0c1425; border:1px solid var(--border); color:var(--text); border-radius:8px;
    padding:6px 11px; font-size:13px; min-width:220px;
  }}
  .chip {{
    border:1px solid var(--border); background:#0c1425; color:var(--muted); border-radius:8px;
    padding:6px 10px; font-size:12px; font-weight:600; cursor:pointer;
  }}
  .chip.active {{ background:rgba(56,189,248,0.16); color:#7dd3fc; border-color:rgba(56,189,248,0.5); }}
  .btn-ghost {{
    border:1px solid var(--border); background:transparent; color:var(--muted); border-radius:8px;
    padding:6px 10px; font-size:12px; cursor:pointer;
  }}
  .btn-ghost:hover {{ color:var(--text); border-color:#475569; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid #1b2740; text-align:left; vertical-align:middle; }}
  th {{ color:var(--muted); font-weight:600; font-size:11.5px; text-transform:uppercase; }}
  td.num, th.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
  .b-ok {{ background:rgba(34,197,94,0.16); color:#86efac; }}
  .b-err {{ background:rgba(239,68,68,0.2); color:#fca5a5; }}
  .b-l2 {{ background:rgba(245,158,11,0.2); color:#fcd34d; }}
  .b-l3 {{ background:rgba(239,68,68,0.25); color:#fecaca; }}
  .b-l0 {{ background:rgba(148,163,184,0.16); color:#cbd5e1; }}
  .modal-bg {{
    display:none; position:fixed; inset:0; background:rgba(2,6,23,0.75); z-index:50;
    align-items:center; justify-content:center; padding:16px;
  }}
  .modal-bg.open {{ display:flex; }}
  .modal {{
    background:var(--panel2); border:1px solid rgba(239,68,68,0.5); border-radius:14px;
    max-width:440px; width:100%; padding:20px; box-shadow:0 20px 50px rgba(0,0,0,0.6);
  }}
  .modal h3 {{ margin:0 0 8px; color:#fca5a5; font-size:17px; }}
  .modal p {{ margin:0 0 14px; color:var(--muted); font-size:13px; line-height:1.5; }}
  .modal label {{ display:flex; align-items:center; gap:8px; font-size:13px; margin-bottom:10px; cursor:pointer; }}
  .modal-actions {{ display:flex; justify-content:flex-end; gap:10px; margin-top:16px; }}
  .toast {{
    position:fixed; bottom:18px; right:18px; background:#1e293b; border:1px solid var(--border);
    color:var(--text); padding:10px 14px; border-radius:10px; font-size:13px; display:none; z-index:60;
  }}
</style>
</head>
<body>
<div class="topbar">
  <div class="brand">
    <div id="statusDot" class="dot"></div>
    <div>
      <h1>Local-First Computer Use — Control Center</h1>
      <div class="sub" id="subMeta">Đang tải trạng thái hệ thống...</div>
    </div>
  </div>
  <div class="controls">
    <div class="seg" role="group" aria-label="Safety Mode">
      <button id="btnStrict" onclick="setMode('strict')">🛡️ An Toàn</button>
      <button id="btnTurbo" onclick="setMode('turbo')">⚡ Turbo</button>
      <button id="btnUnrestricted" onclick="openUnrestrictedModal()">🔓 Toàn Quyền</button>
    </div>
    <span id="countdownPill" class="countdown"></span>
    <button id="btnKill" class="btn-kill" onclick="toggleKill()">🛑 DỪNG KHẨN CẤP</button>
  </div>
</div>

<div id="modeBanner" class="banner"></div>

<div class="wrap">
  <div class="pills" id="statusPills"></div>

  <div class="kpis">
    <div class="card"><div class="kpi-lbl">Tổng Token Đã Dùng</div><div id="kpiUsed" class="kpi-val c-blue">0</div><div id="kpiInOut" class="kpi-sub">In: 0 • Out: 0</div></div>
    <div class="card"><div class="kpi-lbl">Tiết Kiệm Ước Tính</div><div id="kpiSaved" class="kpi-val c-green">0</div><div class="kpi-sub">So với chụp full-screen 1080p</div></div>
    <div class="card"><div class="kpi-lbl">Tỉ Lệ Tiết Kiệm</div><div id="kpiPct" class="kpi-val c-green">0%</div><div class="kpi-sub">UIA/DOM 0-screenshot + Skill</div></div>
    <div class="card"><div class="kpi-lbl">Tổng Số Lệnh</div><div id="kpiCalls" class="kpi-val c-purple">0</div><div id="kpiImg" class="kpi-sub">Ảnh gửi model: 0 tok</div></div>
  </div>

  <div class="grid2">
    <div class="card">
      <h2>Dòng Thời Gian Token <span style="font-size:11.5px;color:var(--muted);font-weight:400;">Xanh dương: đã dùng • Xanh lá: tiết kiệm</span></h2>
      <div id="timelineBox" style="min-height:210px;"></div>
    </div>
    <div class="card">
      <h2>Phân Bổ Theo Tool</h2>
      <div id="toolBars"></div>
    </div>
  </div>

  <div class="card">
    <h2>
      <span>Nhật Ký Hoạt Động &amp; Quyết Định Bảo Mật (Live)</span>
      <div class="toolbar">
        <button class="chip active" id="fltAll" onclick="setFilter('all')">Tất cả</button>
        <button class="chip" id="fltPolicy" onclick="setFilter('policy')">Bảo mật (L0–L3)</button>
        <button class="chip" id="fltBlocked" onclick="setFilter('blocked')">Bị chặn / Lỗi</button>
        <input id="searchBox" class="filter-inp" type="text" placeholder="Lọc tool, mục tiêu, L2/L3..." oninput="renderTable()" />
        <button class="btn-ghost" onclick="resetTelemetry()">Xóa bộ đếm token</button>
      </div>
    </h2>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>Thời gian</th><th>Loại</th><th>Hành động / Tool</th><th>Cấp</th><th>Trạng thái</th>
            <th class="num">Độ trễ</th><th class="num">Token</th><th class="num">Tiết kiệm</th>
          </tr>
        </thead>
        <tbody id="logBody"></tbody>
      </table>
    </div>
  </div>
</div>

<div id="unresModal" class="modal-bg">
  <div class="modal">
    <h3>⚠️ Bật chế độ Toàn Quyền (Unrestricted)?</h3>
    <p>AI sẽ chạy không hỏi xác nhận và có thể truy cập cả các mục nhạy cảm. Chỉ còn giữ duy nhất phanh dừng khẩn cấp <b>Win+Alt+K</b> và nút <b>DỪNG KHẨN CẤP</b>.</p>
    <label><input type="checkbox" id="chkAutoRevert" checked /> Tự động quay về <b>An Toàn</b> sau 30 phút</label>
    <label><input type="checkbox" id="chkRevertReboot" checked /> Tự động quay về <b>An Toàn</b> khi khởi động lại máy</label>
    <div class="modal-actions">
      <button class="btn-ghost" onclick="closeUnrestrictedModal()">Hủy</button>
      <button class="btn-kill" onclick="confirmUnrestricted()">Bật Toàn Quyền</button>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
window.__CU_CSRF__ = {json.dumps(csrf_token)};
let lastState = null;
let activeFilter = 'all';

function esc(s) {{
  return String(s ?? '').replace(/[&<>"']/g, m => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));
}}
function fmtNum(n) {{ return Number(n || 0).toLocaleString('en-US'); }}
function fmtTime(ms) {{
  if (!ms) return '-';
  const d = new Date(ms);
  return d.toTimeString().slice(0,8);
}}
function fmtCountdown(sec) {{
  if (sec == null || sec < 0) return '';
  const m = Math.floor(sec / 60), s = Math.floor(sec % 60);
  return String(m).padStart(2,'0') + ':' + String(s).padStart(2,'0');
}}
function showToast(msg) {{
  const t = document.getElementById('toast');
  t.textContent = msg; t.style.display = 'block';
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => t.style.display = 'none', 2600);
}}

async function apiPost(path, body) {{
  const res = await fetch(path, {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', 'X-CU-CSRF': window.__CU_CSRF__ }},
    body: JSON.stringify(body || {{}})
  }});
  const data = await res.json();
  if (!res.ok || data.ok === false) {{
    showToast('Lỗi: ' + (data.detail || data.error || data.status || res.status));
  }}
  await fetchState();
  return data;
}}

async function setMode(mode) {{
  const d = await apiPost('/api/mode', {{ mode }});
  if (d.ok) showToast(mode === 'turbo' ? 'Đã bật chế độ Turbo ⚡' : 'Đã chuyển về chế độ An Toàn 🛡️');
}}
function openUnrestrictedModal() {{
  document.getElementById('unresModal').classList.add('open');
}}
function closeUnrestrictedModal() {{
  document.getElementById('unresModal').classList.remove('open');
}}
async function confirmUnrestricted() {{
  const autoMin = document.getElementById('chkAutoRevert').checked ? 30 : 0;
  const revReboot = document.getElementById('chkRevertReboot').checked;
  closeUnrestrictedModal();
  const d = await apiPost('/api/mode', {{ mode: 'unrestricted', autoRevertMinutes: autoMin, revertOnReboot: revReboot }});
  if (d.ok) showToast('Đã bật Toàn Quyền 🔓' + (autoMin ? ' (tự hoàn tác sau 30 phút)' : ''));
}}
async function toggleKill() {{
  if (!lastState) return;
  if (lastState.killSwitchActive || lastState.pausedForHuman) {{
    const d = await apiPost('/api/resume', {{}});
    if (d.ok) showToast('Đã tiếp tục hoạt động ▶');
  }} else {{
    const d = await apiPost('/api/kill', {{}});
    if (d.ok) showToast('ĐÃ KÍCH HOẠT DỪNG KHẨN CẤP 🛑');
  }}
}}
async function resetTelemetry() {{
  if (!confirm('Xóa toàn bộ bộ đếm token lịch sử?')) return;
  const d = await apiPost('/api/metrics/reset', {{}});
  if (d.ok) showToast('Đã đặt lại bộ đếm token');
}}

function setFilter(f) {{
  activeFilter = f;
  for (const [id, val] of [['fltAll','all'],['fltPolicy','policy'],['fltBlocked','blocked']]) {{
    document.getElementById(id).classList.toggle('active', val === f);
  }}
  renderTable();
}}

function renderTimeline(events) {{
  const box = document.getElementById('timelineBox');
  const slice = (events || []).slice(-40);
  if (!slice.length) {{
    box.innerHTML = '<div style="color:var(--muted);padding:60px 0;text-align:center;font-size:13px;">Chưa có dữ liệu lệnh cu_* nào.</div>';
    return;
  }}
  const w = 780, h = 210, pl = 46, pr = 12, pt = 14, pb = 24;
  const pw = w - pl - pr, ph = h - pt - pb;
  const maxV = Math.max(100, ...slice.map(e => (e.totalTokens || 0) + (e.savedTokensEst || 0)));
  const slot = pw / slice.length, bw = Math.max(4, Math.min(20, slot * 0.68));
  let svg = `<svg viewBox="0 0 ${{w}} ${{h}}" style="width:100%;height:auto;display:block;">`;
  for (const f of [0, 0.25, 0.5, 0.75, 1]) {{
    const y = pt + ph * (1 - f);
    svg += `<line x1="${{pl}}" y1="${{y}}" x2="${{w-pr}}" y2="${{y}}" stroke="#23314d" stroke-dasharray="3 3"/>`;
    svg += `<text x="${{pl-6}}" y="${{y+4}}" text-anchor="end" fill="#8fa0b8" font-size="10">${{Math.round(maxV*f)}}</text>`;
  }}
  slice.forEach((ev, i) => {{
    const tot = ev.totalTokens || 0, sav = ev.savedTokensEst || 0;
    const x = pl + i * slot + (slot - bw) / 2;
    const ht = (tot / maxV) * ph, hs = (sav / maxV) * ph;
    const yt = pt + ph - ht, ys = yt - hs;
    svg += `<rect x="${{x.toFixed(1)}}" y="${{ys.toFixed(1)}}" width="${{bw.toFixed(1)}}" height="${{Math.max(0,hs).toFixed(1)}}" rx="2" fill="#22c55e" opacity="0.65"><title>${{esc(ev.tool)}} | Tiết kiệm: ${{sav}}</title></rect>`;
    svg += `<rect x="${{x.toFixed(1)}}" y="${{yt.toFixed(1)}}" width="${{bw.toFixed(1)}}" height="${{Math.max(1,ht).toFixed(1)}}" rx="2" fill="#38bdf8"><title>${{esc(ev.tool)}} | Dùng: ${{tot}}</title></rect>`;
  }});
  svg += '</svg>';
  box.innerHTML = svg;
}}

function renderToolBars(byTool) {{
  const box = document.getElementById('toolBars');
  const entries = Object.entries(byTool || {{}}).sort((a,b) => (b[1].totalTokens||0) - (a[1].totalTokens||0));
  if (!entries.length) {{
    box.innerHTML = '<div style="color:var(--muted);font-size:13px;">Chưa có thống kê tool.</div>';
    return;
  }}
  const maxT = Math.max(1, ...entries.map(e => e[1].totalTokens || 0));
  box.innerHTML = entries.slice(0, 8).map(([name, d]) => {{
    const pct = Math.max(3, Math.round(((d.totalTokens || 0) / maxT) * 100));
    return `<div class="bar-row"><div class="bar-head"><span><b>${{esc(name)}}</b> (${{d.calls}} lần)</span><span>${{fmtNum(d.totalTokens)}} tok</span></div><div class="bar-track"><div class="bar-fill" style="width:${{pct}}%"></div></div></div>`;
  }}).join('');
}}

function renderTable() {{
  if (!lastState) return;
  const q = (document.getElementById('searchBox').value || '').trim().toLowerCase();
  const rows = (lastState.unifiedLog || []).filter(item => {{
    if (activeFilter === 'policy' && item.kind !== 'policy') return false;
    if (activeFilter === 'blocked' && item.ok) return false;
    if (q) {{
      const hay = `${{item.tool}} ${{item.target}} ${{item.level}} ${{item.status}} ${{item.detail}} ${{item.source}}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
  const tbody = document.getElementById('logBody');
  if (!rows.length) {{
    tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:24px;">Không có bản ghi phù hợp.</td></tr>';
    return;
  }}
  tbody.innerHTML = rows.slice(0, 80).map(r => {{
    const lvlCls = r.level === 'L3' ? 'b-l3' : (r.level === 'L2' ? 'b-l2' : 'b-l0');
    const stCls = r.ok ? 'b-ok' : 'b-err';
    const targetTxt = r.target ? ` <span style="color:var(--muted);font-size:12px;">→ ${{esc(r.target)}}</span>` : '';
    const detTxt = r.detail ? `<div style="color:var(--muted);font-size:11.5px;margin-top:2px;">${{esc(r.detail)}}</div>` : '';
    return `<tr>
      <td style="white-space:nowrap;color:var(--muted);">${{fmtTime(r.tsMs)}}</td>
      <td>${{r.kind === 'policy' ? '🛡️ Bảo mật' : '⚙️ Tool'}}</td>
      <td><b>${{esc(r.tool)}}</b>${{targetTxt}}${{detTxt}}</td>
      <td>${{r.level ? `<span class="badge ${{lvlCls}}">${{esc(r.level)}}</span>` : '-'}}</td>
      <td><span class="badge ${{stCls}}">${{esc(r.status)}}</span></td>
      <td class="num">${{r.elapsedMs ? r.elapsedMs.toFixed(0)+' ms' : '-'}}</td>
      <td class="num">${{r.totalTokens ? fmtNum(r.totalTokens) : '-'}}</td>
      <td class="num c-green">${{r.savedTokensEst ? '+'+fmtNum(r.savedTokensEst) : '-'}}</td>
    </tr>`;
  }}).join('');
}}

function renderState(s) {{
  lastState = s;
  const prof = s.policyProfile || {{ mode: 'strict' }};
  const mode = prof.mode || 'strict';
  const killed = !!s.killSwitchActive;

  const dot = document.getElementById('statusDot');
  dot.className = 'dot ' + (killed ? 'killed' : mode);

  document.getElementById('btnStrict').className = mode === 'strict' ? 'active-strict' : '';
  document.getElementById('btnTurbo').className = mode === 'turbo' ? 'active-turbo' : '';
  document.getElementById('btnUnrestricted').className = mode === 'unrestricted' ? 'active-unrestricted' : '';

  const cd = document.getElementById('countdownPill');
  if (mode === 'unrestricted' && prof.remainingSeconds != null) {{
    cd.style.display = 'inline-block';
    cd.textContent = '⏱ Tự hoàn tác: ' + fmtCountdown(prof.remainingSeconds);
  }} else {{
    cd.style.display = 'none';
  }}

  const killBtn = document.getElementById('btnKill');
  if (killed || s.pausedForHuman) {{
    killBtn.className = 'btn-kill resume';
    killBtn.textContent = '▶ TIẾP TỤC HOẠT ĐỘNG';
  }} else {{
    killBtn.className = 'btn-kill';
    killBtn.textContent = '🛑 DỪNG KHẨN CẤP';
  }}

  const banner = document.getElementById('modeBanner');
  if (killed) {{
    banner.className = 'banner warn-killed';
    banner.style.display = 'block';
    banner.textContent = '🛑 ĐANG KÍCH HOẠT DỪNG KHẨN CẤP (KILL_SWITCH). Mọi thao tác AI đều bị chặn cứng. Bấm "TIẾP TỤC HOẠT ĐỘNG" khi bạn đã sẵn sàng.';
  }} else if (mode === 'unrestricted') {{
    banner.className = 'banner warn-unrestricted';
    banner.style.display = 'block';
    banner.textContent = '🔓 CHẾ ĐỘ TOÀN QUYỀN ĐANG BẬT — AI không bị hỏi xác nhận và có thể truy cập ứng dụng nhạy cảm. Phanh khẩn cấp Win+Alt+K luôn hoạt động.';
  }} else if (mode === 'turbo') {{
    banner.className = 'banner warn-turbo';
    banner.style.display = 'block';
    banner.textContent = '⚡ CHẾ ĐỘ TURBO ĐANG BẬT — Bỏ qua hỏi xác nhận L2 để chạy nhanh liền mạch. Ứng dụng mật khẩu & bí mật (L3) vẫn được khóa chặt.';
  }} else {{
    banner.style.display = 'none';
  }}

  document.getElementById('subMeta').textContent = `v${{s.version}} • ${{s.stateDir}}`;
  const clientNames = (s.clients || []).map(c => c.client || ('PID ' + c.pid)).join(', ');
  document.getElementById('statusPills').innerHTML = `
    <span class="pill">CuEngine: <b>${{s.daemonRunning ? 'Đang chạy (PID ' + (s.daemonPid || '?') + ')' : 'Chờ lệnh (Lazy)'}}</b></span>
    <span class="pill">CuWatchdog: <b>${{s.watchdogPid ? 'PID ' + s.watchdogPid : 'Sẵn sàng'}}</b></span>
    <span class="pill">AI Client đang nối: <b>${{s.activeClients || 0}}</b>${{clientNames ? ' (' + esc(clientNames) + ')' : ''}}</span>
    <span class="pill">Phanh khẩn cấp: <b>Win+Alt+K</b></span>
  `;

  const m = s.metrics || {{}};
  document.getElementById('kpiUsed').textContent = fmtNum(m.totalTokens);
  document.getElementById('kpiInOut').textContent = `In: ${{fmtNum(m.totalInputTokens)}} • Out: ${{fmtNum(m.totalOutputTokens)}}`;
  document.getElementById('kpiSaved').textContent = fmtNum(m.totalSavedTokensEst);
  document.getElementById('kpiPct').textContent = (m.savingsPct || 0).toFixed(1) + '%';
  document.getElementById('kpiCalls').textContent = fmtNum(m.totalCalls);
  document.getElementById('kpiImg').textContent = `Ảnh gửi model: ${{fmtNum(m.totalImageTokens)}} tok`;

  renderTimeline(m.recentEvents || []);
  renderToolBars(m.byTool || {{}});
  renderTable();
}}

async function fetchState() {{
  try {{
    const res = await fetch('/api/state', {{ cache: 'no-store' }});
    if (res.ok) renderState(await res.json());
  }} catch (e) {{}}
}}

fetchState();
setInterval(fetchState, 2000);
</script>
</body>
</html>
"""


def create_control_center_server(
    state_dir: Path,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    csrf_token: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, Dict[str, Any]]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    token = csrf_token or secrets.token_urlsafe(24)
    html_bytes = _render_control_center_html(token).encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _drain_body(self) -> None:
            try:
                clen = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return
            if 0 < clen <= _MAX_BODY_BYTES:
                try:
                    self.rfile.read(clen)
                except Exception:
                    pass

        def _check_origin(self) -> bool:
            if not is_allowed_origin(self.headers.get("Origin")):
                self._drain_body()
                self._send_json(403, {"ok": False, "error": "FORBIDDEN_ORIGIN"})
                return False
            return True

        def _check_csrf(self) -> bool:
            hdr = (self.headers.get("X-CU-CSRF") or "").strip()
            if not hmac.compare_digest(hdr, token):
                self._drain_body()
                self._send_json(403, {"ok": False, "error": "INVALID_CSRF"})
                return False
            return True

        def _read_json_body(self) -> Dict[str, Any]:
            try:
                clen = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return {}
            if clen <= 0 or clen > _MAX_BODY_BYTES:
                return {}
            raw = self.rfile.read(clen)
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}

        def do_GET(self) -> None:
            if not self._check_origin():
                return
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            if path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(html_bytes)
                return
            if path == "/api/health":
                self._send_json(200, {"ok": True, "version": __version__, "pid": os.getpid(), "stateDir": str(sd)})
                return
            if path == "/api/state":
                self._send_json(200, collect_control_center_state(sd))
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if not self._check_origin() or not self._check_csrf():
                return
            path = self.path.split("?", 1)[0].rstrip("/")
            body = self._read_json_body()
            audit = WormAuditLog(sd)

            if path == "/api/mode":
                mode = str(body.get("mode") or "strict").strip().lower()
                if mode not in {"strict", "turbo", "unrestricted"}:
                    self._send_json(400, {"ok": False, "error": "INVALID_MODE"})
                    return
                auto_min = body.get("autoRevertMinutes")
                if mode == "unrestricted" and auto_min is None:
                    auto_min = 30
                revert_reboot = bool(body.get("revertOnReboot", True))
                res = write_local_policy_profile(
                    sd,
                    mode,
                    auto_revert_minutes=int(auto_min) if auto_min else None,
                    revert_on_reboot=revert_reboot,
                )
                audit.append(
                    "L2" if mode in {"turbo", "unrestricted"} else "L1",
                    "control_center_ui",
                    "system",
                    "set_profile",
                    res.get("status", "UNKNOWN"),
                    {"mode": mode, "autoRevertMinutes": auto_min, "revertOnReboot": revert_reboot},
                )
                self._send_json(200 if res.get("ok") else 409, res)
                return

            if path == "/api/kill":
                payload = json.dumps({"source": "control_center", "reason": "USER_DASHBOARD_KILL", "ts": time.time()}, separators=(",", ":"))
                (sd / "KILL_SWITCH").write_text(payload, encoding="utf-8")
                audit.append("L1", "control_center_ui", "system", "kill", "KILL_SWITCH_ACTIVE", {})
                self._send_json(200, {"ok": True, "status": "KILL_SWITCH_ACTIVE"})
                return

            if path == "/api/resume":
                kf = sd / "KILL_SWITCH"
                if kf.exists():
                    try:
                        kf.unlink()
                    except OSError:
                        pass
                clear_paused_for_human(sd)
                audit.append("L1", "control_center_ui", "system", "resume_kill", "RESUMED", {"via": "control_center_ui"})
                self._send_json(200, {"ok": True, "status": "RESUMED"})
                return

            if path == "/api/metrics/reset":
                res = reset_metrics(sd)
                audit.append("L1", "control_center_ui", "metrics", "reset", "METRICS_RESET", {})
                self._send_json(200, res)
                return

            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", int(port)), _Handler)
    except OSError:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)

    actual_port = httpd.server_address[1]
    meta = {
        "ok": True,
        "url": f"http://127.0.0.1:{actual_port}",
        "port": actual_port,
        "pid": os.getpid(),
        "csrfToken": token,
        "stateDir": str(sd),
        "startedAt": time.time(),
    }
    info_path = sd / CONTROL_CENTER_INFO_FILE
    try:
        info_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    except OSError:
        pass
    return httpd, meta


def read_live_control_center(state_dir: Path, timeout_s: float = 0.4) -> Optional[Dict[str, Any]]:
    info_path = Path(state_dir) / CONTROL_CENTER_INFO_FILE
    if not info_path.exists():
        return None
    try:
        meta = json.loads(info_path.read_text(encoding="utf-8-sig"))
        url = str(meta.get("url") or "").rstrip("/")
        if not url.startswith("http://127.0.0.1:"):
            return None
        with urllib.request.urlopen(f"{url}/api/health", timeout=timeout_s) as resp:
            if resp.status == 200:
                return meta
    except Exception:
        return None
    return None


def ensure_control_center_process(
    state_dir: Path,
    root_dir: Path = ROOT_DIR,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    startup_timeout_s: float = 3.0,
) -> Optional[Dict[str, Any]]:
    sd = Path(state_dir)
    live = read_live_control_center(sd)
    if live is not None:
        return live

    env = dict(os.environ)
    env["CU_STATE_DIR"] = str(sd)
    env["PYTHONPATH"] = f"{root_dir}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    cmd = [sys.executable, "-m", "cu_mcp", "control-center", "--state-dir", str(sd), "--port", str(port), "--no-tray"]
    creationflags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    try:
        subprocess.Popen(
            cmd,
            cwd=str(root_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except Exception:
        return None

    deadline = time.time() + max(0.5, startup_timeout_s)
    while time.time() < deadline:
        live = read_live_control_center(sd, timeout_s=0.25)
        if live is not None:
            return live
        time.sleep(0.08)
    return None


def serve_control_center(state_dir: Path, port: int = DEFAULT_CONTROL_CENTER_PORT) -> int:
    sd = Path(state_dir)
    httpd, meta = create_control_center_server(sd, port=port)
    sys.stderr.write(f"[cu_mcp] Control Center listening on {meta['url']}\n")
    sys.stderr.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        info_path = sd / CONTROL_CENTER_INFO_FILE
        try:
            if info_path.exists():
                cur = json.loads(info_path.read_text(encoding="utf-8-sig"))
                if cur.get("pid") == os.getpid():
                    info_path.unlink(missing_ok=True)
        except Exception:
            pass
    return 0
