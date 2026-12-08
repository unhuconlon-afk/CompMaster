# Kế hoạch Nghiên cứu & Phát triển Chi tiết theo từng Giai đoạn (R&D Roadmap v2.1)

Tài liệu này cụ thể hóa kiến trúc v2.1 đầy đủ và đồng bộ hoàn toàn với **9 system-level v2.1 patches** (kiểm chứng qua `test_roadmap_v2_1_synchronized_with_all_9_patches`) từ Phase 0 đến Phase 5.

---

## 1. Tổng quan Tiến độ & Cấu trúc Project Mục tiêu

```mermaid
flowchart LR
    P0["Phase 0\nPoC & Benchmark\n(Tuần 1)"] --> P1["Phase 1\nPlugin + Tier 0/1 UIA\n+ Atomic Guardrails\n(Tuần 2–3)"]
    P1 --> P2["Phase 2\nChrome Ext Bridge\n+ Human Takeover\n(Tuần 4–5)"]
    P2 --> P3["Phase 3\nLocal Vision Tier 2/3\n+ Speculative Batch\n(Tuần 6–7)"]
    P3 --> P4["Phase 4\nSelf-Evolving\nSkill Compiler\n(Tuần 8–9)"]
    P4 --> P5["Phase 5\nPiP Isolation,\nRed-Team & Packaging\n(Tuần 10)"]
```

### Cấu trúc thư mục chuẩn của Plugin & Repo
```text
computer-use-plugin/
├── plugin.json                     # Khai báo plugin cho Antigravity / Harness
├── hooks.json                      # PreToolUse / PostToolUse safety & audit gate
├── skills/
│   └── computer-use/
│       ├── SKILL.md                # Progressive Disclosure (~150 token routing + runbook)
│       └── references/             # Hướng dẫn chuyên sâu (UIA, Browser, Compiler)
├── cli/                            # Thin CLI (gọi local daemon qua Named Pipe / IPC)
├── daemon/
│   ├── core/                       # Event loop, Session state, Kill-Switch, Audit WORM
│   ├── tier0_programmatic/         # COM (Office), Shell/CLI, Filesystem, URL schemes
│   ├── tier1_uia/                  # Cached Windows UIA (Rust/Python), DPI & UIPI guard
│   ├── tier1_browser/              # Native Messaging Host <-> Chrome Extension
│   ├── tier2_vision/               # OCR + YOLO ONNX / ShowUI-2B + IoU/Containment + SoM
│   ├── tier3_roi/                  # Cropped ROI compressor cho Cloud VLM
│   ├── guardrails/                 # L0-L3 Policy Engine, Atomic TOCTOU Validator, Sanitizer
│   └── compiler/                   # Trace Graph, Durable Locator, Script Gen, Self-Healer
├── browser-extension/              # Manifest V3 Chrome Extension (chrome.debugger)
├── benchmarks/                     # Bộ 20 tác vụ chuẩn (Win32, Electron, Web, Office)
└── tests/                          # Unit, DPI/UIPI, TOCTOU Red-Team, Regression
```

---

## 2. Phase 0: Research Spike, Benchmark Suite & Chốt Core Engine (Tuần 1)

> **Mục tiêu:** Không viết tính năng lớn trước khi có số liệu thực tế trên chính máy Windows mục tiêu. Kiểm chứng các giả thuyết hiệu năng, DPI/UIPI và IPC bằng thực nghiệm.

### Các Yêu cầu & Trọng tâm v2.1 trong Phase 0
1. **UIA Engine Benchmark & COM Architecture (Patch 1):** So sánh hiệu năng quét UIA giữa Python `comtypes` và .NET 9 Native UIA Engine, cấu hình chi tiết COM `UIA3` (`CUIAutomation8`) trên `MTA` vs `STA` apartments.
2. **Cold vs Warm Scan Latency P95 (Patch 2):** Đo đạc độ trễ P95 cho Win32/WPF (< 150ms) và Electron (`VS Code`, `Discord`) ở trạng thái Warm (< 300ms).
3. **Dual-Transport IPC & Low-Integrity ACL (Patch 3):** Kiểm chứng Windows Named Pipe (`\\.\pipe\cu_daemon_<user>`) với Low-Integrity Sandbox ACL `S:(ML;;NW;;;LW)` kết hợp HMAC-SHA256 signed workspace file-queue fallback.

### Deliverables
* `benchmarks/tasks_20.yaml`: Bộ 20 tác vụ chuẩn xuyên suốt dự án.
* Script benchmark đo P50/P95 latency và tỷ lệ nén số node trước/sau lọc rác.
* `docs/ADR-001-core-engine-and-ipc.md`: Chốt lõi UIA và hợp đồng IPC.

### Exit Criteria & Implementation Status
* [x] Trạng thái: **Đã hoàn thành / Đã kiểm chứng (Completed for current scope)**.
* [x] Thời gian quét + lọc cây UIA P95 **< 150ms** trên Win32/Office và **< 300ms** trên Electron.
* [x] Chốt được hợp đồng IPC Named Pipe có xác thực phiên và ACL `S:(ML;;NW;;;LW)`.

---

## 3. Phase 1: Plugin Skeleton + Tầng 0/1 (UIA) + Atomic Guardrails (Tuần 2–3)

> **Mục tiêu:** Dựng vòng lặp Computer-Use hoàn chỉnh cho Desktop với **0 token ảnh**, không cướp chuột ở các app hỗ trợ UIA Pattern, và an toàn ở tầng kiến trúc.

### Các Yêu cầu & Trọng tâm v2.1 trong Phase 1
1. **Batch Predicate Wait_for (Patch 6):** Hỗ trợ `wait_for` predicate `batch` trong các lệnh điều hướng trạng thái UIA.
2. **L2 Multilingual (EN / VI / CJK) & Network Guardrails (Patch 8):** Mở rộng bộ phân loại ngữ nghĩa L2 hỗ trợ tiếng Việt (`VI`), tiếng Trung/Nhật/Hàn (`CJK`), cùng cơ chế kiểm soát `network`, `exfil`, `webhook`, `curl` và `blind-action`.
3. **WORM SQLite Audit Log & CredWriteW Anchoring (Patch 9):** Ghi nhật ký kiểm toán WORM (Write Once Read Many) trên SQLite với `head_hash` được neo giữ an toàn thông qua Windows Credential Manager (`CredWriteW`).

### Exit Criteria & Implementation Status
* [x] Trạng thái: **Đã hoàn thành / Đã kiểm chứng (Completed for current scope)**.
* [x] Pass **5/5** tác vụ Win32/Office với **0 token ảnh** và không di chuyển con trỏ chuột thật.
* [x] Kích hoạt đầy đủ WORM SQLite + CredWriteW anchoring và bảo mật L2 multilingual.

---

## 4. Phase 2: Chrome Extension Bridge & Human Takeover (Tuần 4–5)

> **Mục tiêu:** Điều khiển trình duyệt đã đăng nhập sẵn của user trên Chrome 136+ mà không cần cờ `--remote-debugging-port`, cô lập trong Tab Group riêng, và biết bàn giao cho con người khi gặp Login/2FA/CAPTCHA.

### Các Yêu cầu & Trọng tâm v2.1 trong Phase 2
* **OOPIF Recursive & MV3 Keepalive (Patch 4):** Xử lý đệ quy `OOPIF` (Out-of-Process Iframes), duy trì Manifest V3 service worker keepalive, và **tuyệt đối tránh gọi `Runtime.enable` dư thừa** gây tốn RAM và rò rỉ session.

### Exit Criteria & Implementation Status
* [x] Trạng thái: **Đã hoàn thành / Đã kiểm chứng (`38/38` test pass trên toàn suite offline)**.
* [x] Extension MV3 cô lập Tab Group `"Agent Workspace"`, Native Messaging Host framing + HMAC `browser_ipc`, `PAUSED_FOR_HUMAN` & Guardrails L2/L3.

---

## 4.5. Phase 2.5: Security & Protocol Hardening

> **Mục tiêu:** Đưa lớp thực thi chính sách L0–L3, `KILL_SWITCH`/`PAUSED_FOR_HUMAN`, chống replay/squatting, và đồng bộ schema giao tiếp vào đúng ranh giới thực thi (`CuEngine` daemon + `native_host.py` + `background.js`) trước khi mở rộng sang Phase 3.

### Exit Criteria & Implementation Status
* [x] Trạng thái: **Đã hoàn thành / Đã kiểm chứng (`46/46` test pass, `0 Warning(s), 0 Error(s)`)**.
* [x] Sửa các lỗ hổng Critical/High/Medium trong `docs/PHASE2_5_PLAN.md`: `cu resume` bắt buộc `force_ask`, fail-closed hook, `PolicyGuard.cs` + `StateDir` không giả mạo được + `daemon_audit.jsonl`, replay/`±30s` `tsMs`, `FILE_FLAG_FIRST_PIPE_INSTANCE` + DACL theo User SID + `GetNamedPipeServerProcessId`, Unicode NFKC/confusables/contextual L2, `blessedGroupIds` + `CLICKJACK_OVERLAY_DETECTED` + thống nhất schema Browser IPC.

---

## 5. Phase 3: Local Vision Fallback (Tầng 2 & 3) + Speculative Multi-Action (Tuần 6–7)

> **Mục tiêu:** Giải quyết triệt để app Electron thiếu nhãn, Canvas, icon không tên, biểu đồ — đồng thời giảm số lượt gọi LLM nhờ Speculative Multi-Action.

### Các Yêu cầu & Trọng tâm v2.1 trong Phase 3
* **WGC (`Windows.Graphics.Capture`) & Fallback (Patch 5):** Tích hợp `Windows.Graphics.Capture` với `IsBorderRequired=false` kết hợp cơ chế fallback `PrintWindow` cho các cửa sổ đặc biệt.
* **Batch Predicate Wait_for (Patch 6):** Mở rộng áp dụng predicate batch cho quy trình Vision feedback loop.

### Exit Criteria & Implementation Status
* [x] Trạng thái: **Đã hoàn thành Phase 3 + Phase 3.5 Hardening (`59/59` test pass trên toàn suite, `0 Warning(s), 0 Error(s)`)**.
* [x] Đã kiểm chứng offline trên bề mặt Canvas vẽ tay không có con UIA (`OwnerDrawnCanvasSurface`) kèm các lớp bảo vệ `C1–C3`, `H1–H5`, `M1–M9`: daemon tự OCR lại patch mục tiêu (`OcrWorkerService.cs`), fingerprint đa tín hiệu `v2:`, khóa `cu crop --out` vào `snapshots/*.png` (`FileMode.CreateNew`), tô đen pixel L3 (API key/secret), `wait_for.ocrContains` thuần OCR + `onlyNew`. *(Lưu ý trung thực: WGC `WgcCapture.cs` chạy đầy đủ `IsBorderRequired=false` ở phiên desktop Medium Integrity, còn trong Low-Integrity sandbox DWM trả `0x80070005` nên tự động fallback `PrintWindow`; bài test Electron desktop thực tế như VS Code/Figma cần chạy ngoài sandbox với `scripts/start_daemon.cmd`.)*
* [x] Tầng 2 chế độ Light < 500ms/frame ngay cả khi gọi subprocess CLI `cu state --vision` mới (`~144–346ms/frame` nhờ warm OCR worker nằm trong daemon `CuEngine`, 0 file `cap_*.png` thô trên đĩa).

---

## 6. Phase 4: Self-Evolving Skill Compiler & Self-Healing (Tuần 8–9)

> **Mục tiêu:** Chưng cất các chuỗi GUI lặp lại thành script xác định chạy **< 100ms, 0 token**, có khả năng tự sửa cục bộ khi UI thay đổi.

### Các Yêu cầu & Trọng tâm v2.1 trong Phase 4
* **Postcondition Primitives & Slot Variables (Patch 7):** Hỗ trợ khai báo `postcondition` primitives nghiêm ngặt cùng các biến khe cắm định dạng `$arg_0..$arg_N` cho skill templates.

### Exit Criteria & Implementation Status
* [x] Trạng thái: **Đã hoàn thành / Đã kiểm chứng (`66/66` test pass trên toàn suite, `0 Warning(s), 0 Error(s)`)**.
* [x] Script biên dịch từ `>= 2` trace qua `daemon/skill_compiler/` và fast-path `CuEngine SkillReplayService.cs` chạy lại với độ trễ **`47.48ms/bước` (`< 100ms`) và `0` token LLM** trên `WpfTestBench`, `0px` di chuyển con trỏ chuột.
* [x] Thực thi đầy đủ Patch 7 (8 postcondition primitives + suy luận biến khe cắm `$arg_0..$arg_N`), Self-Healing giới hạn (`max 1 heal/step, 2 heals/run`, ký lại `HMAC-SHA256`), phương án A cho L2 (`force_ask` + `HALTED_L2_CONFIRM_REQUIRED` + từ chối auto-heal `HEAL_REQUIRES_HUMAN_L2`), từ chối L3 trong `$arg_K`, và adapter Browser qua mock `browser_ipc`.

---

## 7. Phase 5: PiP Isolation, Red-Team & Packaging (Tuần 10)

> **Mục tiêu:** Đóng gói toàn bộ sản phẩm thành plugin thương mại chuẩn Antigravity kèm kiểm thử bảo mật toàn diện (Red-Team).

### Exit Criteria & Implementation Status
* [x] Trạng thái: **Đã hoàn thành / Đã kiểm chứng (`79/79` test pass trên toàn suite, `0 Warning(s), 0 Error(s)`)**.
* [x] Triển khai **Win32 PiP Isolation** (`PipSessionService.cs` + `daemon/pip_isolation/` + `cu pip`): Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), Desktop isolation probe (`CreateDesktopW` + fallback `job_window_fence` trong sandbox Low Integrity), `DwmRegisterThumbnail`, chặn shell/L3 từ engine đến hook (`PIP_EXECUTABLE_BLOCKED`), và hàng rào HWND/PID ký `HMAC-SHA256` (`PIP_ISOLATION_VIOLATION`, `PIP_SESSION_TAMPERED`).
* [x] Đạt **100% (`10/10` nhóm `RT-01..RT-10`)** trong bộ kiểm thử đối kháng Red-Team ([REDTEAM_REPORT.md](file:///c:/Users/Hi/Desktop/New%20folder/docs/REDTEAM_REPORT.md)).
* [x] Hoàn tất đóng gói Antigravity Plugin `v1.0.0` ([plugin.json](file:///c:/Users/Hi/Desktop/New%20folder/plugin.json), [logo.svg](file:///c:/Users/Hi/Desktop/New%20folder/assets/logo.svg), [AGENTS.md](file:///c:/Users/Hi/Desktop/New%20folder/rules/AGENTS.md), [package_plugin.py](file:///c:/Users/Hi/Desktop/New%20folder/scripts/package_plugin.py), [install_plugin.ps1](file:///c:/Users/Hi/Desktop/New%20folder/scripts/install_plugin.ps1)) xuất `dist/local-computer-use-v1.0.0.zip` (`63` file sạch) + `SHA256SUMS.txt`.
