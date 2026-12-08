# CLI, Snapshot Format, and Guardrails Reference

## Commands

- `cu state [--app <substr>] [--hwnd <hex>] [--diff] [--vision] [--som] [--include-shell]`
  - Scans target window using `IUIAutomationCacheRequest`. Auto-triggers or forces vision perception (`--vision`), emitting `v1..vN` visual references and Set-of-Mark overlays (`{sid}_som.png`). Use `--include-shell` to include Windows Taskbar (`Shell_TrayWnd`) in window listings.
- `cu crop [<ref> | --rect x,y,w,h] [--pad 24] [--max-dim 1024] [--out <path>]`
  - Captures a token-saving Region of Interest (ROI) around an element reference or explicit rectangle with padding and max dimensions, validating against L3 sensitive window/element redaction and returning token savings metrics.
- `cu act <ref> <invoke|click|right_click|double_click|hover|set_value|toggle|select|expand|scroll_item|press_key|hotkey|type_text> [--val "..."] [--approved]`
  - Resolves `<ref>` (`e1..eN` or `v1..vN`). Supports UIA Pattern execution, DPI-aware mouse fallback/right-click/double-click/hover, Visual ROI dHash TOCTOU protection (`TOCTOU_VISUAL_DRIFTED`), and Hardware ScanCode `press_key`/`hotkey`/`type_text`.
- `cu mouse <move|hover|click|left_click|right_click|double_click|middle_click|drag|scroll> --x <int> --y <int> [--end-x <int> --end-y <int>] [--delta -3] [--horizontal] [--steps 10] [--hwnd <hex>] [--require-foreground] [--approved]`
  - Executes DPI-aware Virtual Desktop mouse input via `SendInput(INPUT_MOUSE)` with L3 sensitive window blocking, UIPI integrity check, PiP fence enforcement, and sticky-button release guard.
- `cu launch <target> [--args "..."] [--working-dir <dir>] [--approved]`
  - Launches applications or URIs on the desktop (`taskmgr`, `notepad`, `calc`, `https://`, `ms-settings:...`). Safe GUI allowlist runs as L1; arbitrary executables require `--approved` in `strict` mode; password managers / watchdog targets are blocked at L3.
- `cu key "<keys_or_text>" [--mode hotkey|press_key|type_text] [--hwnd <hex>] [--app <substr>] [--global] [--browser] [--tab-id <id>] [--repeat 1] [--interval-ms 15] [--require-foreground] [--no-activate] [--approved]`
  - Sends canonicalized key chords via atomic `INPUT[]` `SendInput(KEYEVENTF_SCANCODE | KEYEVENTF_EXTENDEDKEY)` on Desktop (including global system hotkeys with `--global`) or CDP `Input.dispatchKeyEvent` / `Input.insertText` on Browser. Enforces L0-L3 keyboard policy (`Win+Alt+K`/`Ctrl+Alt+Delete` hard-blocked; `Delete`/`Alt+F4`/`Ctrl+Enter`/`Win+R` require `--approved`), PiP fence, and modifier release guard.
- `cu batch <actions.json> [--approved]`
  - Executes up to 5 speculative actions sequentially, supporting mixed `eK`, `vK`, `{"key": "Ctrl+S", "mode": "hotkey"}`, and `wait_for` (`ocrContains` / `nameContains`) with pre-step online UIA validation and L2/L3 gating.
- `cu skill list | show <id> | trace-start [--name <label>] | trace-end | mine [--min-runs 2] | compile --name <id> [--trace-ids id1,id2] | run <id> [--args '[...]'] [--hwnd <hex>] [--app <substr>] [--approved] | delete <id>`
  - Compiles `>= 2` verified non-L3 traces into HMAC-signed workflows with inferred `$arg_0..$arg_N` slots, deterministic Patch 7 postcondition primitives (`element_exists`, `element_gone`, `value_equals`, `text_contains`, `toggle_state`, `tree_hash_changed`, `window_title_contains`, `file_exists`), `< 100ms/step` replay (`0` LLM tokens), and bounded self-healing.
- `cu pip start [--mode job_window_fence|secondary_desktop] | status | attach [--hwnd <hex>|--app <substr>] | detach --hwnd <hex> | launch --exe <path> [--args '[...]'] | stop [--kill-apps]`
  - Enforces an HMAC-signed HWND/PID isolation fence (`pip_session.json`) and Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), blocking access to unattached desktop windows (`PIP_ISOLATION_VIOLATION`) and prohibiting shell binaries (`powershell`/`cmd`/etc.).
- `cu tier0 fs-list <dir>` | `cu tier0 fs-read <file> [--max-bytes 8192]` | `cu tier0 csv-summary <file>` | `cu tier0 com-probe <prog_id>`
- `cu kill` | `cu resume [--reset-kill]` | `cu status`
- `cu audit [--limit 20] [--verify]`

## Atomic Status Codes

| Status | Meaning |
| :--- | :--- |
| `CHANGED` | UIA tree hash changed after action |
| `NO_EFFECT` | Element disabled or UIA tree unchanged after settle window |
| `BLOCKED_MODAL` | New modal dialog detected after action |
| `UIPI_DENIED` | Target process has higher integrity level than executor |
| `TOCTOU_WINDOW_SWAPPED` | Target HWND closed or PID changed before commit |
| `TOCTOU_FOCUS_CHANGED` | Foreground window changed when `require_foreground` is true |
| `TOCTOU_ELEMENT_DRIFTED` | ControlType/AutomationId changed or BBox shifted > 5px |
| `HALTED_L2_CONFIRM_REQUIRED` | Batch or compiled skill halted before unapproved L2 action |
| `KILLED_BY_USER` | `.cu_state/KILL_SWITCH` is active |
| `SKILL_TAMPERED` | Compiled skill HMAC-SHA256 verification failed |
| `POSTCONDITION_FAILED` | Patch 7 deterministic postcondition failed after step/workflow |
| `HEAL_REQUIRES_HUMAN_L2` | Bounded Self-Healer refused auto-healing an L2 commit step |
| `HEAL_AMBIGUOUS` | Self-Healer aborted because top candidates lacked `>= 0.15` score margin |
| `MISSING_SLOT_ARG` | Required `$arg_0..$arg_N` slot missing from `--args` |
| `PIP_ISOLATION_VIOLATION` | Target window/PID is outside the active PiP isolation fence |
| `PIP_SESSION_TAMPERED` | `pip_session.json` failed HMAC-SHA256 integrity verification (fail-closed) |
| `PIP_EXECUTABLE_BLOCKED` | Shell or privileged executable rejected from PiP `launch` |
| `INVALID_KEY_SPEC` | Malformed, unknown, or modifier-only key combo specification |
| `TEXT_TOO_LONG` | Keyboard `type_text` input exceeded the 2048 character safety limit |
| `SENDINPUT_BLOCKED` | `SendInput` rejected or blocked (for example by UIPI or desktop state) |
| `WATCHDOG_LATCH_LOCKED` | Emergency `CuWatchdog` kill latch is active; requires explicit `cu resume --reset-kill` |
