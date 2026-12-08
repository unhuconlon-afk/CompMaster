# Kế hoạch chi tiết Phase 2.5 — Security & Protocol Hardening

> **Mục tiêu:** Vá triệt để các lỗ hổng bảo mật và lỗi không khớp giao thức được chỉ ra trong báo cáo đánh giá rủi ro (#1–#18, ưu tiên 4 lỗ hổng Nghiêm trọng, 5 lỗ hổng Cao và các lỗ hổng Trung bình/Thấp) trước khi mở rộng bề mặt tấn công sang Local Vision ở Phase 3.
> **Ràng buộc bắt buộc:** Giữ tương thích 100% với **38/38 test** hiện có của Phase 0–2, chỉ dùng Python 3.12 stdlib và `.NET 9` offline build (`0 Warning(s), 0 Error(s)`).

---

## 1. Chuyển dịch kiến trúc cốt lõi

Ở Phase 0–2, các lớp kiểm soát L0–L3, `KILL_SWITCH` và ghi WORM audit chủ yếu đặt ở phía `cli/cu.py` và `hooks/pre_tool_guard.py`. Nếu AI agent bị prompt-injection có thể chạy lệnh Python trực tiếp, nó có thể đọc `.cu_state/session.key`, tự ký envelope hoặc sửa `stateDir` để đi vòng qua CLI.

**Nguyên tắc kiến trúc mới của Phase 2.5:** Đưa ranh giới thực thi (Enforcement Boundary) vào đúng điểm thực thi thực tế:
- `CuEngine` Daemon (`.NET 9`): tự giữ `stateDir` nội bộ, duy trì hardware kill latch `s_hardwareKillLatched`, tự chạy `PolicyGuard` L0–L3 trên cửa sổ và control live qua UIA, kiểm tra replay/timestamp `±30s`, chống pipe squatting (`FILE_FLAG_FIRST_PIPE_INSTANCE`) với DACL user-SID, và tự ghi `daemon_audit.jsonl` hash-chain.
- `native_host.py` + `background.js`: áp chính sách L0–L3 + `KILL_SWITCH`/`PAUSED_FOR_HUMAN` + replay cache ngay tại `poll_once`, thống nhất schema giao tiếp (`translate_envelope_for_extension`), chặn `add_active_tab_to_group` từ native host, kiểm tra `blessedGroupIds`, bắt buộc `expectedOrigin` (theo từng OOPIF session) và `backendDOMNodeId`, xác minh live `Accessibility.getPartialAXTree` + chống clickjacking qua `DOM.scrollIntoViewIfNeeded` & `DOM.getNodeForLocation`.

---

## 2. Bảng ánh xạ Lỗ hổng → Giải pháp → File & Test

| # | Lỗ hổng | Mức | Giải pháp Phase 2.5 | File thay đổi | Mốc | Test kiểm chứng |
|---|---|---|---|---|---|---|
| 1 | Agent tự chạy `cu resume` gỡ `PAUSED_FOR_HUMAN` & `KILL_SWITCH` | 🔴 Nghiêm trọng | Hook trả `force_ask` với `cu resume`; chặn sửa/xoá `KILL_SWITCH`/`PAUSED_FOR_HUMAN`; daemon giữ `s_hardwareKillLatched` khi bấm `Win+Alt+K`. | `hooks/pre_tool_guard.py`, `engine/CuEngine/DaemonServer.cs` | M2.5.2, M2.5.3 | `test_vuln1_resume_requires_force_ask_and_state_files_protected` |
| 2 | `session.key` trong workspace + daemon không chạy policy L0–L3 | 🔴 Nghiêm trọng | Thêm `PolicyGuard.cs` + kiểm trong `UiaService.ExecuteAtomic` & `native_host.poll_once`; truyền `approved`; ghi `daemon_audit.jsonl`; hook chặn đọc `session.key` & ghi thẳng `ipc/requests`. | `engine/CuEngine/PolicyGuard.cs`, `UiaService.cs`, `DaemonServer.cs`, `native_host.py` | M2.5.3, M2.5.4 | `test_vuln2_vuln3_daemon_enforces_policy_and_unspoofable_statedir` |
| 3 | Giả mạo `req.StateDir` để né `KILL_SWITCH` | 🔴 Nghiêm trọng | `DaemonServer.Dispatch("act")` luôn ghi đè `StateDir = stateDir` nội bộ; `UiaService` kiểm cả `KILL_SWITCH` và `PAUSED_FOR_HUMAN`. | `engine/CuEngine/DaemonServer.cs`, `engine/CuEngine/UiaService.cs` | M2.5.3 | `test_vuln2_vuln3_daemon_enforces_policy_and_unspoofable_statedir` |
| 4 | Native host tự gọi `add_active_tab_to_group` + chỉ check title nhóm | 🔴 Nghiêm trọng | Cấm `add_active_tab_to_group` từ native host (`DENIED_USER_GESTURE_REQUIRED`); chỉ popup mới thêm `groupId` vào `blessedGroupIds` + `chrome.storage.session`; chặn origin L3 (`DENIED_L3_ORIGIN`). | `browser-extension/manifest.json`, `browser-extension/background.js`, `native_host.py` | M2.5.4 | `test_vuln4_vuln7_vuln13_vuln15_extension_and_native_host_hardening` |
| 5 | Hook bị vượt qua qua `CuEngine act`, `import cu`, copy script | 🟠 Cao | Bổ sung `_DIRECT_BYPASS_RE` chặn `CuEngine act`, `import cu`, copy/rename `cu.py`/`CuEngine.exe`, truy cập `session.key`/`ipc/requests`. | `hooks/pre_tool_guard.py` | M2.5.2 | `test_vuln5_vuln6_hook_blocks_bypasses_and_fails_closed` |
| 6 | Hook có nguy cơ fail-open khi file JSON lỗi | 🟠 Cao | Bọc `evaluate_pre_tool_use` & `main` bằng `try/except` trả về `deny` (`HOOK_FAIL_CLOSED`). | `hooks/pre_tool_guard.py` | M2.5.2 | `test_vuln5_vuln6_hook_blocks_bypasses_and_fails_closed` |
| 7 | Bỏ qua `expectedOrigin` rỗng; chưa kiểm OOPIF origin | 🟠 Cao | Bắt buộc `expectedOrigin` (`MISSING_EXPECTED_ORIGIN`); kiểm tra origin đúng `sessionId` qua `DOM.getDocument(depth:0)` và kiểm lại ngay trước action. | `browser-extension/background.js`, `native_host.py` | M2.5.4 | `test_vuln4_vuln7_vuln13_vuln15_extension_and_native_host_hardening` |
| 8 | `tier0 fs-read` không giới hạn đường dẫn | 🟠 Cao | `_validate_tier0_path`: resolve canonical path, chặn `.cu_state` & secret patterns mở rộng, giới hạn trong workspace/`tempdir`/`CU_ALLOWED_ROOTS`. | `cli/tier0.py`, `cli/policy.py` | M2.5.2 | `test_vuln8_tier0_workspace_confinement_and_state_dir_block` |
| 9 | Bảo vệ SQLite WORM & bổ sung log phía daemon | 🟠 Cao | Bật `PRAGMA trusted_schema = OFF;` trong SQLite WORM; bổ sung `daemon_audit.jsonl` hash-chain do daemon ghi. | `cli/audit_worm.py`, `engine/CuEngine/DaemonServer.cs` | M2.5.2, M2.5.3 | `test_vuln2_vuln3_daemon_enforces_policy_and_unspoofable_statedir` |
| 10 | Thiếu chống replay & timestamp IPC | 🟡 Trung bình | Envelope 5 trường `id\|command\|payloadJson\|nonce\|tsMs` (`±30s` -> `STALE_TIMESTAMP`) + cache `seenNonces` (`REPLAY_DETECTED`) ở cả Daemon & Native Host (vẫn giữ tương thích 4 trường legacy). | `Models.cs`, `DaemonServer.cs`, `cli/cu.py`, `native_host.py` | M2.5.3, M2.5.4 | `test_vuln10_vuln11_replay_stale_timestamp_and_pipe_squatting_dacl` |
| 11 | Pipe thiếu `FIRST_PIPE_INSTANCE`, DACL `AU` rộng, chưa check PID | 🟡 Trung bình | Dùng `FILE_FLAG_FIRST_PIPE_INSTANCE` (`PIPE_SQUATTING_DETECTED`), DACL theo SID user hiện tại + `S:(ML;;NW;;;LW)`; `cu.py` kiểm `GetNamedPipeServerProcessId`. | `Win32Native.cs`, `DaemonServer.cs`, `cli/cu.py` | M2.5.3, M2.5.4 | `test_vuln10_vuln11_replay_stale_timestamp_and_pipe_squatting_dacl` |
| 12 | Né L2 bằng zero-width, homoglyph, NFKC, nút `"OK"` trên trang thanh toán | 🟡 Trung bình | `normalize_for_policy` (NFKC + strip `Cf`) + `fold_confusables` (giữ tiếng Việt/CJK) + `L2_CONTEXTUAL_COMMIT` đồng bộ Python & C#. | `cli/policy.py`, `engine/CuEngine/PolicyGuard.cs` | M2.5.2, M2.5.3 | `test_vuln12_unicode_zero_width_homoglyph_and_contextual_l2` |
| 13 | Clickjacking / chiếm focus trên trình duyệt | 🟡 Trung bình | Bắt buộc `backendDOMNodeId`, kiểm `getPartialAXTree`, `scrollIntoViewIfNeeded`, hit-test `getNodeForLocation` (`CLICKJACK_OVERLAY_DETECTED`). | `browser-extension/background.js` | M2.5.4 | `test_vuln4_vuln7_vuln13_vuln15_extension_and_native_host_hardening` |
| 14 | TOCTOU `ref` trong `batch` & validate file batch | 🟡 Trung bình | Hook kiểm chặt list 1..5 dict; `cu.py` lưu danh tính ban đầu của các `ref` và ngắt với `TOCTOU_BATCH_REF_MUTATED` nếu đổi giữa chừng. | `hooks/pre_tool_guard.py`, `cli/cu.py` | M2.5.2, M2.5.4 | `test_vuln14_batch_ref_mutation_aborts`, `test_vuln5_vuln6_hook_blocks_bypasses_and_fails_closed` |
| 15 | Lệch schema `cu.py` ↔ `native_host.py` ↔ `background.js` | 🟡 Trung bình | Thêm `translate_envelope_for_extension` + `run_native_stdio_host` trong `native_host.py`; đồng bộ tham số và OOPIF trong `background.js`. | `native_host.py`, `browser-extension/background.js`, `cli/cu.py` | M2.5.4 | `test_vuln4_vuln7_vuln13_vuln15_extension_and_native_host_hardening` |
| 16–18 | Prompt injection / DoS, Sandbox bridge, Tích tụ snapshot | ℹ️ / 🔵 Thấp | Kết hợp `<untrusted_ui>` nonce, daemon cứng hoá toàn bộ policy, và giữ tối đa **50** file snapshot `s*.yml` gần nhất. | `cli/cu.py`, `cli/policy.py` | M2.5.4 | Toàn bộ suite `tests/` |

---

## 3. Trình tự triển khai

1. **M2.5.1:** Tài liệu kế hoạch chi tiết (`docs/PHASE2_5_PLAN.md` + artifact).
2. **M2.5.2:** Hardening `cli/policy.py`, `cli/tier0.py`, `hooks/pre_tool_guard.py`, `cli/audit_worm.py`.
3. **M2.5.3:** Hardening `.NET 9 CuEngine` (`PolicyGuard.cs`, `Models.cs`, `Win32Native.cs`, `UiaService.cs`, `DaemonServer.cs`) + Release build.
4. **M2.5.4:** Hardening & đồng bộ schema `cli/cu.py`, `daemon/tier1_browser/native_host.py`, `browser-extension/manifest.json`, `browser-extension/background.js`.
5. **M2.5.5:** Bộ test `tests/test_phase2_5_hardening.py`, full verification gate (`python -m unittest discover -s tests -v`), cập nhật `docs/PROGRESS.md` & `docs/computer_use_rd_roadmap.md`.
