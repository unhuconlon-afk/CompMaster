# CompMaster — Local-First Hybrid Computer Use (`v2.1.0`)

[![Release](https://img.shields.io/badge/version-v2.1.0-22c55e.svg)](https://github.com/unhuconlon-afk/CompMaster)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0ea5e9.svg)](#)
[![Runtime](https://img.shields.io/badge/.NET%209%20%7C%20Python%203.10%2B-Zero%20External%20Deps-a78bfa.svg)](#)
[![MCP](https://img.shields.io/badge/MCP-2025--03--26%20Universal-f59e0b.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**CompMaster (`local-computer-use`)** is a zero-setup, local-first **Universal MCP Server & Antigravity Plugin** for fast, low-token, and strictly guarded Windows Desktop & Browser automation.

Works out of the box with **Antigravity, Claude Desktop, Claude Code, Cursor, Windsurf, VS Code Copilot, OpenAI Codex CLI**, and local HTTP integrations (**n8n**, Python SDK, custom UIs).

---

## Key Features

### 1. Live Local Control Center & Native Windows System Tray (`v2.1.0`)
- **Single-Page Live Dashboard (`http://127.0.0.1:38452/`):** Dark-mode local web app (pure Python stdlib, zero external CDNs, live 2-second updates without flicker) showing:
  - **3-Tier Safety Switch** + countdown timer + one-click **Emergency Stop / Resume**.
  - **Real-time Token Telemetry** (tokens used, estimated tokens saved vs. screenshot-based agents, SVG timeline, per-tool breakdown).
  - **Unified Activity & Policy Decision Feed** merging `token_metrics.jsonl` and tamper-evident `audit_worm.sqlite`.
- **Native `.NET 9` System Tray (`CuTray.exe`):** Lazy-starts automatically when any AI client connects (never clutters Windows startup). Color-coded status icon (**Green** = Safe, **Amber** = Turbo, **Red** = Unrestricted, **Red X** = Killed). Left-click opens Control Center; right-click switches modes or triggers Emergency Stop.

### 2. 3-Tier Safety Mode & Hard Guardrails
| Mode | Label | L2 Confirmations (`Send`, `Delete`, `Pay`...) | L3 Secrets (`1Password`, `.ssh`, `.env`) | `CuWatchdog` (`Win+Alt+K`) | Auto-Revert |
|---|---|---|---|---|---|
| `strict` | **An Toàn (Safe)** | Prompts / Blocks | Blocked | Always Active | Default |
| `turbo` | **Turbo An Toàn** | **Bypassed (Fast Flow)** | **Still Blocked** | Always Active | Persistent until off |
| `unrestricted` | **Toàn Quyền** | Bypassed | Allowed (except Watchdog) | Always Active | **30m timer + Windows Reboot** |

- **Out-of-process `CuWatchdog.exe`:** Immutable kill switches (`Win+Alt+K`, `Ctrl+Alt+Pause`, screen-corner panic, triple-`Esc`, heartbeat timeout) with `TerminateJobObject` + One-Way Latch.
- **WORM SQLite Audit Log** + **PiP Isolation** + fail-closed `hooks/pre_tool_guard.py`.

### 3. Fast, Low-Token Hybrid Execution Engine (`0` Screenshots by Default)
1. **Compiled Skill Replay:** `< 100ms/step`, **`0` LLM tokens** for repeated workflows.
2. **Tier 0 (CLI / API / COM / FS):** Direct local operations with zero UI overhead.
3. **Tier 1 (Cached Windows UIA + Physical Mouse/Keyboard + Chrome MV3 Bridge):** Scopes directly to browser `RootWebArea`, supports single-turn `act + observe` (`return_state: true`), and cuts token cost by **60%+** vs. screenshot-only browser agents.
4. **Tier 2 / Tier 3 (Local WinRT OCR + ROI Crop):** Only falls back to small cropped regions when UIA/DOM isn't exposed.

---

## Quick Start

### Prerequisites
- **Windows 10 / 11**
- **Python 3.10+** (pure standard library — zero `pip` packages required)
- **.NET 9 SDK** (only needed if building from source; release zips include prebuilt `CuEngine.exe`, `CuWatchdog.exe`, and `CuTray.exe`)

### Build from Source & Install

```powershell
# 1. Build .NET 9 Release binaries (zero NuGet dependencies)
dotnet build engine/CuEngine/CuEngine.csproj -c Release
dotnet build engine/CuWatchdog/CuWatchdog.csproj -c Release
dotnet build engine/CuTray/CuTray.csproj -c Release

# 2. Verify environment & binaries
python -m cu_mcp doctor

# 3. Open Live Control Center & System Tray
python -m cu_mcp dashboard

# 4. Auto-register MCP server for Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Codex, Antigravity
python -m cu_mcp install --clients auto --dry-run
python -m cu_mcp install --clients auto
```

### Install as Antigravity Plugin
```powershell
powershell -ExecutionPolicy Bypass -File scripts/install_plugin.ps1
```

### Run Local Streamable HTTP MCP Server (for n8n / SDKs)
```powershell
python -m cu_mcp serve --transport http --port 38451
```

---

## Project Architecture

```text
CompMaster/
├── cu_mcp/                  # Universal MCP Server (stdio & 127.0.0.1 HTTP, 12 tools, resources, prompts)
│   ├── control_center.py    # Live single-page Control Center web server + CSRF-protected API
│   ├── lifecycle.py         # Multi-client PID leases + lazy CuWatchdog / CuEngine / CuTray bootstrap
│   ├── backends/            # DesktopBackend abstraction & WindowsDesktopBackend
│   ├── tools/               # Modular MCP tools with MCP 2025-03-26 Annotations
│   └── transports/          # stdio & Streamable HTTP (Bearer + Origin guarded)
├── engine/
│   ├── CuEngine/            # .NET 9 Windows UIA, SendInput Mouse/Keyboard, WGC/OCR, Skill Replay, PolicyGuard
│   ├── CuWatchdog/          # .NET 9 Out-of-process emergency kill watchdog
│   └── CuTray/              # .NET 9 WinForms System Tray companion app
├── cli/                     # Unified CLI, 3-tier policy_profile, L0-L3 policy, WORM audit, token telemetry
├── daemon/                  # Chrome MV3 Native Host, ARIA normalizer, Local Vision/OCR, Skill Compiler, PiP
├── browser-extension/       # Chrome MV3 Extension (Tab Group isolation, zero Runtime.enable)
├── hooks/                   # Fail-closed PreToolUse security guardrail hook
├── scripts/                 # Packager (Antigravity + Standalone MCP zips), installers, Chrome host registration
└── tests/                   # Unit, integration, packaging & red-team test suites
```

---

## Testing & Packaging

```powershell
# Run core & regression tests
python -m unittest tests.test_v2_1_control_center tests.test_v2_universal_mcp tests.test_v1_5_performance tests.test_token_telemetry tests.test_phase5_packaging tests.test_tier1_browser tests.test_phase2_browser -v

# Package both Antigravity Plugin & Standalone Universal MCP release zips
python scripts/package_plugin.py --target all
```

## License
Released under the [MIT License](LICENSE).
