# Kế hoạch Triển khai Phase 5 — PiP Isolation, Adversarial Red-Team & Commercial Antigravity Plugin Packaging (`docs/PHASE5_PLAN.md`)

> Kế hoạch chi tiết cho Phase 5 (`M5.1 → M5.5`): cô lập phiên tác vụ Agent bằng Win32 Job Object + HMAC Window/PID Fence + DWM Thumbnail (`M5.2`), kiểm thử đối kháng Red-Team 10 nhóm mối đe dọa (`M5.3`), và đóng gói Antigravity Plugin thương mại `v1.0.0` (`M5.4 → M5.5`).

## Các mốc triển khai
- **M5.1:** Lập kế hoạch & kiến trúc chi tiết (`docs/PHASE5_PLAN.md` và artifact `phase5_plan.md`).
- **M5.2:** Win32 PiP Isolation trong `.NET 9` (`Win32Native.cs`, `Models.cs`, `PolicyGuard.cs`, `PipSessionService.cs`, nối vào `UiaService`, `CaptureService`, `SkillReplayService`, `DaemonServer`, `Program`) + Python controller (`daemon/pip_isolation/`), `cu pip` trong `cli/cu.py`, và bảo vệ trong `hooks/pre_tool_guard.py`.
- **M5.3:** Bộ Red-Team `RT-01..RT-10` trong `tests/test_phase5_redteam.py` + `scripts/run_redteam.py` xuất `docs/REDTEAM_REPORT.md`.
- **M5.4:** Packaging Antigravity chuẩn (`assets/logo.svg`, `rules/AGENTS.md`, `plugin.json`, `scripts/package_plugin.py`, `scripts/install_plugin.ps1`, `tests/test_phase5_packaging.py`) -> `dist/local-computer-use-v1.0.0.zip` + `SHA256SUMS.txt`.
- **M5.5:** Build Release + Packaging + Red-Team 100% + toàn bộ `unittest discover` PASS + cập nhật `PROGRESS.md`, Roadmap v2.1 và `walkthrough.md`.
