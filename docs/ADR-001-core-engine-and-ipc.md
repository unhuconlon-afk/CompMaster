# ADR-001: Core UIA Engine Choice and Dual-Transport IPC Architecture

## Status
Accepted (Phase 0 / Phase 1 Architecture Decision)

## Context
Implementing high-performance, secure, and robust computer use automation on Windows requires evaluating core UI Automation (UIA) APIs, threading apartments, and secure Inter-Process Communication (IPC) channels between the thin CLI/Harness and the system-level automation daemon.

---

## 1. UIA Engine Choice: .NET 9 Native UIA Engine vs Pure Python `comtypes`

### Comparison
* **Pure Python `comtypes`**:
  * *Pros*: Pure Python, minimal compiled dependencies.
  * *Cons*: Heavy object allocation overhead, slow COM dispatch, significant latency when traversing complex UIA trees (often > 400ms for deep Electron/WPF apps), difficult memory management for COM pointers (`IUnknown::Release`), and poor handling of COM threading apartments.
* **.NET 9 Native UIA Engine (`System.Windows.Automation`) / C# Wrapper**:
  * *Pros*: Excellent garbage collection, native .NET performance, high-speed COM interop, robust built-in support for `CacheRequest` (`AutomationCacheRequest`), and native multithreading safety.
  * *Cons*: Requires .NET 9 runtime or ahead-of-time compilation.

### Decision
We select **.NET 9 Native UIA Engine** wrapped by a high-performance Python-to-.NET IPC bridge for all heavy UIA tree queries and caching operations.

---

## 2. COM / UIA Architecture & Threading Apartments (`UIA2` vs `UIA3`)

* **UIA2 (`CUIAutomation`) vs UIA3 (`CUIAutomation8`)**:
  * `CUIAutomation8` supports modern UI elements, live regions, and improved accessibility patterns across Chromium/Electron and modern Win32/WPF applications.
* **Apartment Types (`MTA` vs `STA`)**:
  * UIA COM objects frequently require `STA` (Single-Threaded Apartment) for UI event handling and invoke patterns, while high-throughput background scanning benefits from `MTA` (Multi-Threaded Apartment) initialization.
  * *Decision*: The daemon worker pool initializes UIA COM objects in `STA` mode for direct element invocation and action execution, while using cached tree snapshots for read-heavy operations across threads.

---

## 3. Cold vs Warm Scan Latency Benchmarks

Performance targets for UI tree retrieval, filtering, and sanitization:
* **Win32 / WPF**: Cold scan < 250ms, Warm scan (cached `CacheRequest`) **< 150ms**.
* **Electron / Chromium**: Cold scan < 500ms, Warm scan **< 300ms**.

### Measured Benchmark Results (`benchmarks/phase0_results.json`, targetNodes=15, iterations=2)
| Mode / Engine | Mean (ms) | P50 (ms) | P95 (ms) | Speedup vs Uncached | Target Gate |
|---|---|---|---|---|---|
| Cold First Scan (`UIA2` Cached) | 99.30 | 99.30 | 99.30 | — | Measured baseline |
| `UIA2` Uncached (`TreeWalker`) | 141.69 | 141.69 | 144.83 | 1.00x | Baseline |
| `UIA2` Cached (`CacheRequest`) | 58.40 | 58.40 | 66.33 | 2.43x | PASS (< 150ms) |
| COM `UIA3` (`CUIAutomation8`) `MTA` | 37.00 | 37.00 | 39.20 | 3.83x | PASS (< 150ms) |
| COM `UIA3` (`CUIAutomation8`) `STA` | 44.80 | 44.80 | 50.67 | 3.16x | PASS (< 150ms) |

*Noise reduction*: `40%` (`15` raw nodes -> `9` kept elements; estimated token reduction from `570` raw tokens to `154` compact file-backed tokens). `dpiAwarenessV2 = true` (`systemDpi = 96`, `windowDpi = 96`).

---

## 4. Dual-Transport IPC Architecture & Security

To ensure robust sandboxing and desktop isolation on Windows, the system implements a **Dual-Transport IPC Architecture**:

1. **Primary Transport: Windows Named Pipe**
   * Path: `\\.\pipe\cu_daemon_<user>`
   * **Low-Integrity Sandbox ACL**: Explicitly secured with DACL `S:(ML;;NW;;;LW)` (Low Integrity Mandatory Label), allowing sandboxed low-integrity clients to communicate with medium/high integrity daemons securely.
   * **Authentication**: HMAC-SHA256 signed session tokens exchanged upon initial handshake.
2. **Fallback Transport: Workspace File-Queue**
   * Path: `ipc/requests` -> `ipc/responses` inside the encrypted workspace directory.
   * Used when named pipe connections are restricted by restrictive container boundaries.
3. **DPI Awareness & UIPI Verification**
   * Enforces `PerMonitorV2` DPI awareness (`SetProcessDpiAwarenessContext`) to guarantee 0-pixel coordinate offset scaling across multi-monitor setups.
   * Enforces UIPI (User Interface Privilege Isolation) integrity verification to reject cross-privilege injection attacks.
