# Kế hoạch Chi tiết Phase 3 — Local Vision Fallback (Tầng 2 & 3) + WGC/PrintWindow + Speculative Multi-Action

> **Mục tiêu:** Giải quyết triệt để app Electron thiếu nhãn, Canvas, icon không tên, biểu đồ (tầng 2 `< 500ms/frame` ở chế độ Light, pass `>= 4/5` tác vụ Electron/Canvas/Icon) và tối ưu lượt gọi LLM nhờ Tier 3 ROI (`cu crop`) + Speculative Multi-Action (`cu batch` với `wait_for`).

---

## 1. Kiến trúc & Bất biến Bắt buộc

1. **Offline & Không phụ thuộc gói ngoài:**
   - `.NET 9` giữ nguyên `<TargetFramework>net9.0-windows</TargetFramework>` và `NuGet.Config` (`<clear />`), không thêm `PackageReference`.
   - Python 3.12 thuần thư viện chuẩn (`stdlib` + cầu nối PowerShell WinRT `Windows.Media.Ocr` chạy ngầm dạng singleton warm worker).
2. **Bảo mật & Guardrails (Kế thừa Phase 2.5):**
   - Kiểm tra `PolicyGuard.IsL3Window` và `KILL_SWITCH` / `PAUSED_FOR_HUMAN` **trước khi chụp bất kỳ pixel nào** (`DENIED_L3`).
   - Mọi click qua vision (`v1..vN`) đều phải qua phân loại `L0–L3` (`L2_BLIND_ACTION` nếu thiếu OCR text & thiếu `AutomationId`, `L2_COMMIT_ACTION` cho nút commit đa ngữ) và kiểm tra **Atomic Visual ROI Hash TOCTOU** (`expectedPatchHash`, ngưỡng tương đồng dHash `>= 0.85` -> sai khác báo `TOCTOU_VISUAL_DRIFTED`).
   - `hooks/pre_tool_guard.py` fail-closed cho `cu crop`, `cu state --vision --som`, chặn gọi thẳng `CuEngine capture` / `CuEngine vision-act` / import `tier2_vision` / `tier3_roi`.
3. **Window Capture & OCR (Patch 5):**
   - WGC (`Windows.Graphics.Capture`) qua COM interop WinRT với `IGraphicsCaptureSession3.put_IsBorderRequired(false)` + tự động fallback mượt sang `PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT)` / `BitBlt`.
   - `Windows.Media.Ocr` chạy qua worker PowerShell WinRT ấm (`~30–160ms/frame`) để bảo đảm tổng thời gian Tầng 2 Light `< 500ms/frame`.

---

## 2. Phân rã Công việc theo Mốc & Subagent (`flash_lite`, không chồng chéo file)

| Mốc | Subagent / Người thực hiện | Quyền sở hữu file (Disjoint) | Hợp đồng & Cổng kiểm chứng |
|---|---|---|---|
| **M3.1** | Coordinator | `docs/PHASE3_PLAN.md`, artifact `phase3_vision_plan.md`, `docs/PROGRESS.md` | Khóa kiến trúc, phân rã DTO/IPC và cập nhật checkpoint |
| **M3.2** | Subagent 1 (`flash_lite`): *CuEngine Capture & Vision Action Author* | `engine/CuEngine/{Models.cs, Win32Native.cs, PolicyGuard.cs, CaptureService.cs, UiaService.cs, DaemonServer.cs, Program.cs, WpfTestBench.cs}` | Thêm `SnapshotDto.MaxEmptyContainerRatio`, `WaitForPredicate.TreeHashChangedFrom/Disappeared`, `CaptureService` (WGC borderless + `PrintWindow` fallback + dHash + box detector + `crop` + `ExecuteVisionAtomic`), và `OwnerDrawnCanvasSurface` trong `WpfTestBench`. Build Release `0 Warning, 0 Error` + `46/46` test cũ pass. |
| **M3.3a** | Subagent 2A (`flash_lite`): *Tier 2 Local Vision Pipeline Author* | `daemon/tier2_vision/{__init__.py, router.py, ocr_engine.py, detector.py, fusion.py, som_renderer.py}` | Router tự kích hoạt (`< 3` node tương tác trên cửa sổ `>= 300x300` hoặc `> 40%` container rỗng hoặc `--vision`), singleton WinRT OCR worker, `IoU >= 0.6` + quy tắc Containment `>= 80%`, phát sinh `v1..vN`, vẽ `{sid}_som.png`. |
| **M3.3b** | Subagent 2B (`flash_lite`): *Tier 3 ROI Cropper & Skill Docs Author* | `daemon/tier3_roi/{__init__.py, roi_cropper.py}`, `skills/computer-use/SKILL.md`, `skills/computer-use/references/cli-and-guardrails.md` | `crop_roi` với `--pad 24`, `--max-dim 1024`, tính `tokenSavingsPct`, dọn PNG > 30 file, chặn L3/path nhạy cảm, cập nhật tài liệu skill. |
| **M3.4** | Subagent 3 (`flash_lite`): *CLI Vision, Speculative Batch & Guardrail Integrator* | `cli/cu.py`, `cli/policy.py`, `hooks/pre_tool_guard.py` | Tích hợp `cu state --vision [--som]`, `cu crop`, `cu act vK` (`click`/`invoke`/`set_value` -> `vision_act`), `cu batch` hỗn hợp `eK`+`vK`+`wait_for(ocrContains)` (Patch 6), đồng bộ hook guard & `46/46` regression pass. |
| **M3.5** | Subagent 4 (`flash_lite`) + Coordinator | `tests/test_phase3_vision.py`, `docs/PROGRESS.md`, `docs/computer_use_rd_roadmap.md` | Bộ test E2E Phase 3 (WGC/PrintWindow, router, IoU/Containment, Light `< 500ms`, ROI crop, `vK` L2/TOCTOU, Speculative Batch, `>= 4/5` Electron/Canvas), chạy toàn suite & đồng bộ trạng thái **DONE**. |
