using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Automation;

namespace CuEngine;

internal static class KeyboardService
{
    public const int MaxTextLength = 2048;
    private const int UnicodeChunkCodeUnits = 64;
    private const int MaxRepeatCount = 20;
    private const int MaxIntervalMs = 500;
    private const ushort VkControl = 0x11;
    private const ushort VkShift = 0x10;
    private const ushort VkMenu = 0x12;
    private const ushort VkLWin = 0x5B;
    private const ushort VkReturn = 0x0D;

    private readonly record struct KeyDef(ushort Vk, bool IsExtended = false);

    private static readonly Dictionary<string, KeyDef> KeyMap = new(StringComparer.OrdinalIgnoreCase)
    {
        // Modifiers
        ["Ctrl"] = new(VkControl, false),
        ["Shift"] = new(VkShift, false),
        ["Alt"] = new(VkMenu, false),
        ["Win"] = new(VkLWin, true),

        // Control / Editing
        ["Enter"] = new(VkReturn, false),
        ["Esc"] = new(0x1B, false),
        ["Tab"] = new(0x09, false),
        ["Space"] = new(0x20, false),
        ["Backspace"] = new(0x08, false),
        ["Delete"] = new(0x2E, true),
        ["Insert"] = new(0x2D, true),
        ["CapsLock"] = new(0x14, false),
        ["NumLock"] = new(0x90, true),
        ["ScrollLock"] = new(0x91, false),
        ["PrintScreen"] = new(0x2C, true),
        ["Pause"] = new(0x13, false),
        ["Apps"] = new(0x5D, true),

        // Navigation (extended keys)
        ["Up"] = new(0x26, true),
        ["Down"] = new(0x28, true),
        ["Left"] = new(0x25, true),
        ["Right"] = new(0x27, true),
        ["Home"] = new(0x24, true),
        ["End"] = new(0x23, true),
        ["PageUp"] = new(0x21, true),
        ["PageDown"] = new(0x22, true),

        // Letters A-Z
        ["A"] = new(0x41), ["B"] = new(0x42), ["C"] = new(0x43), ["D"] = new(0x44),
        ["E"] = new(0x45), ["F"] = new(0x46), ["G"] = new(0x47), ["H"] = new(0x48),
        ["I"] = new(0x49), ["J"] = new(0x4A), ["K"] = new(0x4B), ["L"] = new(0x4C),
        ["M"] = new(0x4D), ["N"] = new(0x4E), ["O"] = new(0x4F), ["P"] = new(0x50),
        ["Q"] = new(0x51), ["R"] = new(0x52), ["S"] = new(0x53), ["T"] = new(0x54),
        ["U"] = new(0x55), ["V"] = new(0x56), ["W"] = new(0x57), ["X"] = new(0x58),
        ["Y"] = new(0x59), ["Z"] = new(0x5A),

        // Digits 0-9
        ["0"] = new(0x30), ["1"] = new(0x31), ["2"] = new(0x32), ["3"] = new(0x33),
        ["4"] = new(0x34), ["5"] = new(0x35), ["6"] = new(0x36), ["7"] = new(0x37),
        ["8"] = new(0x38), ["9"] = new(0x39),

        // Function keys F1-F24
        ["F1"] = new(0x70), ["F2"] = new(0x71), ["F3"] = new(0x72), ["F4"] = new(0x73),
        ["F5"] = new(0x74), ["F6"] = new(0x75), ["F7"] = new(0x76), ["F8"] = new(0x77),
        ["F9"] = new(0x78), ["F10"] = new(0x79), ["F11"] = new(0x7A), ["F12"] = new(0x7B),
        ["F13"] = new(0x7C), ["F14"] = new(0x7D), ["F15"] = new(0x7E), ["F16"] = new(0x7F),
        ["F17"] = new(0x80), ["F18"] = new(0x81), ["F19"] = new(0x82), ["F20"] = new(0x83),
        ["F21"] = new(0x84), ["F22"] = new(0x85), ["F23"] = new(0x86), ["F24"] = new(0x87),

        // OEM / Punctuation
        ["Plus"] = new(0xBB),
        ["Equals"] = new(0xBB),
        ["Minus"] = new(0xBD),
        ["Comma"] = new(0xBC),
        ["Period"] = new(0xBE),
        ["Slash"] = new(0xBF),
        ["Backslash"] = new(0xDC),
        ["Semicolon"] = new(0xBA),
        ["Quote"] = new(0xDE),
        ["Backtick"] = new(0xC0),
        ["LeftBracket"] = new(0xDB),
        ["RightBracket"] = new(0xDD),

        // Numpad
        ["Numpad0"] = new(0x60), ["Numpad1"] = new(0x61), ["Numpad2"] = new(0x62),
        ["Numpad3"] = new(0x63), ["Numpad4"] = new(0x64), ["Numpad5"] = new(0x65),
        ["Numpad6"] = new(0x66), ["Numpad7"] = new(0x67), ["Numpad8"] = new(0x68),
        ["Numpad9"] = new(0x69),
        ["NumpadMultiply"] = new(0x6A),
        ["NumpadAdd"] = new(0x6B),
        ["NumpadSubtract"] = new(0x6D),
        ["NumpadDecimal"] = new(0x6E),
        ["NumpadDivide"] = new(0x6F, true),

        // Media & Browser
        ["VolumeMute"] = new(0xAD),
        ["VolumeDown"] = new(0xAE),
        ["VolumeUp"] = new(0xAF),
        ["MediaNext"] = new(0xB0),
        ["MediaPrev"] = new(0xB1),
        ["MediaPlayPause"] = new(0xB3),
        ["BrowserBack"] = new(0xA6),
        ["BrowserForward"] = new(0xA7),
        ["BrowserRefresh"] = new(0xA8),
    };

    private static IntPtr ResolveKeyboardLayout(IntPtr targetHwnd)
    {
        uint tid = targetHwnd != IntPtr.Zero ? Win32Native.GetWindowThreadProcessId(targetHwnd, out _) : 0;
        IntPtr hkl = tid != 0 ? Win32Native.GetKeyboardLayout(tid) : IntPtr.Zero;
        if (hkl == IntPtr.Zero)
            hkl = Win32Native.GetKeyboardLayout(0);
        return hkl;
    }

    private static Win32Native.INPUT MakeScanKeyInput(KeyDef def, IntPtr hkl, bool keyUp)
    {
        uint mapped = Win32Native.MapVirtualKeyExW(def.Vk, Win32Native.MAPVK_VK_TO_VSC_EX, hkl);
        ushort scan = (ushort)(mapped & 0xFF);
        uint prefix = mapped & 0xFF00;
        bool isExtended = def.IsExtended || prefix == 0xE000 || prefix == 0xE100;

        uint flags = keyUp ? Win32Native.KEYEVENTF_KEYUP : 0u;
        if (isExtended)
            flags |= Win32Native.KEYEVENTF_EXTENDEDKEY;

        if (scan != 0)
        {
            flags |= Win32Native.KEYEVENTF_SCANCODE;
            return new Win32Native.INPUT
            {
                type = Win32Native.INPUT_KEYBOARD,
                U = new Win32Native.INPUTUNION
                {
                    ki = new Win32Native.KEYBDINPUT
                    {
                        wVk = 0,
                        wScan = scan,
                        dwFlags = flags,
                        time = 0,
                        dwExtraInfo = IntPtr.Zero
                    }
                }
            };
        }

        return new Win32Native.INPUT
        {
            type = Win32Native.INPUT_KEYBOARD,
            U = new Win32Native.INPUTUNION
            {
                ki = new Win32Native.KEYBDINPUT
                {
                    wVk = def.Vk,
                    wScan = 0,
                    dwFlags = flags,
                    time = 0,
                    dwExtraInfo = IntPtr.Zero
                }
            }
        };
    }

    private static Win32Native.INPUT MakeUnicodeInput(char ch, bool keyUp)
    {
        uint flags = Win32Native.KEYEVENTF_UNICODE | (keyUp ? Win32Native.KEYEVENTF_KEYUP : 0u);
        return new Win32Native.INPUT
        {
            type = Win32Native.INPUT_KEYBOARD,
            U = new Win32Native.INPUTUNION
            {
                ki = new Win32Native.KEYBDINPUT
                {
                    wVk = 0,
                    wScan = ch,
                    dwFlags = flags,
                    time = 0,
                    dwExtraInfo = IntPtr.Zero
                }
            }
        };
    }

    public static Win32Native.INPUT[] BuildChordInputs(IntPtr targetHwnd, IReadOnlyList<string> modifiers, string mainKey)
    {
        IntPtr hkl = ResolveKeyboardLayout(targetHwnd);
        if (!KeyMap.TryGetValue(mainKey, out KeyDef mainDef))
            throw new ArgumentException($"INVALID_KEY_SPEC: Unknown main key '{mainKey}'.");

        var list = new List<Win32Native.INPUT>(modifiers.Count * 2 + 2);
        foreach (string mod in modifiers)
        {
            if (!KeyMap.TryGetValue(mod, out KeyDef modDef))
                throw new ArgumentException($"INVALID_KEY_SPEC: Unknown modifier '{mod}'.");
            list.Add(MakeScanKeyInput(modDef, hkl, keyUp: false));
        }

        list.Add(MakeScanKeyInput(mainDef, hkl, keyUp: false));
        list.Add(MakeScanKeyInput(mainDef, hkl, keyUp: true));

        for (int i = modifiers.Count - 1; i >= 0; i--)
        {
            KeyDef modDef = KeyMap[modifiers[i]];
            list.Add(MakeScanKeyInput(modDef, hkl, keyUp: true));
        }

        return list.ToArray();
    }

    public static List<Win32Native.INPUT[]> BuildUnicodeTextChunks(IntPtr targetHwnd, string text)
    {
        if (text.Length > MaxTextLength)
            throw new ArgumentException($"TEXT_TOO_LONG: Length {text.Length} exceeds limit {MaxTextLength}.");

        IntPtr hkl = ResolveKeyboardLayout(targetHwnd);
        KeyDef enterDef = KeyMap["Enter"];
        var chunks = new List<Win32Native.INPUT[]>();
        var cur = new List<Win32Native.INPUT>(UnicodeChunkCodeUnits * 2);

        void FlushChunk()
        {
            if (cur.Count > 0)
            {
                chunks.Add(cur.ToArray());
                cur.Clear();
            }
        }

        int i = 0;
        while (i < text.Length)
        {
            char ch = text[i];
            if (ch == '\r')
            {
                if (i + 1 < text.Length && text[i + 1] == '\n')
                    i++;
                cur.Add(MakeScanKeyInput(enterDef, hkl, keyUp: false));
                cur.Add(MakeScanKeyInput(enterDef, hkl, keyUp: true));
                i++;
            }
            else if (ch == '\n')
            {
                cur.Add(MakeScanKeyInput(enterDef, hkl, keyUp: false));
                cur.Add(MakeScanKeyInput(enterDef, hkl, keyUp: true));
                i++;
            }
            else if (char.IsHighSurrogate(ch) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                if (cur.Count + 4 > UnicodeChunkCodeUnits * 2)
                    FlushChunk();

                char high = ch;
                char low = text[i + 1];
                // UTF-16 surrogate pair ordering: High Down -> Low Down -> High Up -> Low Up
                cur.Add(MakeUnicodeInput(high, keyUp: false));
                cur.Add(MakeUnicodeInput(low, keyUp: false));
                cur.Add(MakeUnicodeInput(high, keyUp: true));
                cur.Add(MakeUnicodeInput(low, keyUp: true));
                i += 2;
            }
            else
            {
                cur.Add(MakeUnicodeInput(ch, keyUp: false));
                cur.Add(MakeUnicodeInput(ch, keyUp: true));
                i++;
            }

            if (cur.Count >= UnicodeChunkCodeUnits * 2)
                FlushChunk();
        }

        FlushChunk();
        return chunks;
    }

    public static bool IsLowIntegritySandboxTarget(IntPtr hwnd)
    {
        int myRid = Win32Native.GetCurrentIntegrityRid();
        if (myRid < 0)
            return false;
        Win32Native.GetWindowThreadProcessId(hwnd, out uint pid);
        if (pid == 0)
            return false;
        int targetRid = Win32Native.GetProcessIntegrityRid((int)pid);
        if (targetRid < 0 || targetRid > myRid)
            return false;
        if (myRid < 0x2000)
            return true;
        // Restricted/headless desktop sandbox (e.g. non-active WindowStation where GetForegroundWindow() == 0)
        return Win32Native.GetForegroundWindow() == IntPtr.Zero;
    }

    private static bool IsWindowForeground(IntPtr hwnd)
    {
        IntPtr fg = Win32Native.GetForegroundWindow();
        if (fg == IntPtr.Zero) return false;
        if (fg == hwnd) return true;
        return Win32Native.GetAncestor(fg, Win32Native.GA_ROOT) == hwnd;
    }

    public static bool EnsureTargetForeground(
        IntPtr hwnd,
        bool requireForeground,
        bool allowActivate,
        out string errorStatus,
        out string detail)
    {
        errorStatus = "OK";
        detail = string.Empty;

        if (IsWindowForeground(hwnd))
            return true;

        if (requireForeground || !allowActivate)
        {
            IntPtr fgNow = Win32Native.GetForegroundWindow();
            errorStatus = "TOCTOU_FOCUS_CHANGED";
            detail = $"Target window is not in foreground (foreground=0x{fgNow.ToInt64():X8}).";
            return false;
        }

        if (Win32Native.IsIconic(hwnd))
        {
            Win32Native.ShowWindow(hwnd, Win32Native.SW_RESTORE);
        }

        Win32Native.SetForegroundWindow(hwnd);
        Win32Native.BringWindowToTop(hwnd);

        uint fgTid = 0;
        if (!IsWindowForeground(hwnd))
        {
            IntPtr fg = Win32Native.GetForegroundWindow();
            uint curTid = Win32Native.GetCurrentThreadId();
            fgTid = fg != IntPtr.Zero ? Win32Native.GetWindowThreadProcessId(fg, out _) : 0;
            uint targetTid = Win32Native.GetWindowThreadProcessId(hwnd, out _);

            bool attachedFg = false;
            bool attachedTarget = false;
            try
            {
                if (fgTid != 0 && fgTid != curTid)
                    attachedFg = Win32Native.AttachThreadInput(curTid, fgTid, true);
                if (targetTid != 0 && targetTid != curTid && targetTid != fgTid)
                    attachedTarget = Win32Native.AttachThreadInput(curTid, targetTid, true);

                Win32Native.SetForegroundWindow(hwnd);
                Win32Native.BringWindowToTop(hwnd);
            }
            finally
            {
                if (attachedTarget)
                    Win32Native.AttachThreadInput(curTid, targetTid, false);
                if (attachedFg)
                    Win32Native.AttachThreadInput(curTid, fgTid, false);
            }
        }

        bool isLowSandbox = IsLowIntegritySandboxTarget(hwnd);
        int pollLimitMs = (isLowSandbox && fgTid == 0) ? 10 : 120;
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < pollLimitMs)
        {
            if (IsWindowForeground(hwnd))
                return true;
            Thread.Sleep(5);
        }

        if (IsWindowForeground(hwnd))
            return true;

        if (isLowSandbox)
        {
            Win32Native.PostMessageW(hwnd, Win32Native.WM_SETFOCUS, IntPtr.Zero, IntPtr.Zero);
            return true;
        }

        IntPtr finalFg = Win32Native.GetForegroundWindow();
        errorStatus = "TOCTOU_FOCUS_CHANGED";
        detail = $"Unable to activate target window foreground (foreground=0x{finalFg.ToInt64():X8}).";
        return false;
    }

    public static void ReleaseModifiersSafely(IntPtr targetHwnd, IReadOnlyList<string> modifiers, bool forceRelease = false)
    {
        if (modifiers.Count == 0)
            return;

        IntPtr hkl = ResolveKeyboardLayout(targetHwnd);
        var ups = new List<Win32Native.INPUT>(modifiers.Count);
        for (int i = modifiers.Count - 1; i >= 0; i--)
        {
            if (!KeyMap.TryGetValue(modifiers[i], out KeyDef def))
                continue;
            bool pressed = (Win32Native.GetAsyncKeyState(def.Vk) & 0x8000) != 0;
            if (forceRelease || pressed)
            {
                ups.Add(MakeScanKeyInput(def, hkl, keyUp: true));
            }
        }
        if (ups.Count > 0)
        {
            Win32Native.INPUT[] arr = ups.ToArray();
            Win32Native.SendInput((uint)arr.Length, arr, Marshal.SizeOf<Win32Native.INPUT>());
        }
    }

    internal static bool IsKillOrPauseActive(string? stateDir, out string status, out string detail)
    {
        if (!string.IsNullOrWhiteSpace(stateDir))
        {
            if (File.Exists(Path.Combine(stateDir, "KILL_SWITCH")))
            {
                status = "KILLED_BY_USER";
                detail = "KILL_SWITCH file is active.";
                return true;
            }
            if (File.Exists(Path.Combine(stateDir, "PAUSED_FOR_HUMAN")))
            {
                status = "PAUSED_FOR_HUMAN";
                detail = "PAUSED_FOR_HUMAN state is active.";
                return true;
            }
        }
        status = "OK";
        detail = string.Empty;
        return false;
    }

    private static IntPtr BuildPostMessageLParam(KeyDef def, IntPtr hkl, bool keyUp, bool altContext)
    {
        uint mapped = Win32Native.MapVirtualKeyExW(def.Vk, Win32Native.MAPVK_VK_TO_VSC_EX, hkl);
        uint scan = mapped & 0xFF;
        uint prefix = mapped & 0xFF00;
        bool isExtended = def.IsExtended || prefix == 0xE000 || prefix == 0xE100;
        long lp = 1L | ((long)scan << 16);
        if (isExtended) lp |= (1L << 24);
        if (altContext) lp |= (1L << 29);
        if (keyUp) lp |= (1L << 30) | (1L << 31);
        return new IntPtr(lp);
    }

    private static bool PostMessageFallback(
        IntPtr hwnd,
        string normMode,
        string keysOrText,
        int reps,
        int gapMs,
        string? stateDir,
        out string status,
        out string detail)
    {
        if (!IsWindowForeground(hwnd))
            Win32Native.PostMessageW(hwnd, Win32Native.WM_SETFOCUS, IntPtr.Zero, IntPtr.Zero);

        IntPtr hkl = ResolveKeyboardLayout(hwnd);

        if (normMode == "type_text")
        {
            KeyDef enterDef = KeyMap["Enter"];
            for (int r = 0; r < reps; r++)
            {
                int i = 0;
                while (i < keysOrText.Length)
                {
                    if ((i % UnicodeChunkCodeUnits) == 0 && IsKillOrPauseActive(stateDir, out status, out detail))
                        return false;

                    char ch = keysOrText[i];
                    if (ch == '\r' || ch == '\n')
                    {
                        if (ch == '\r' && i + 1 < keysOrText.Length && keysOrText[i + 1] == '\n')
                            i++;
                        Win32Native.PostMessageW(hwnd, Win32Native.WM_KEYDOWN, new IntPtr(enterDef.Vk), BuildPostMessageLParam(enterDef, hkl, false, false));
                        Win32Native.PostMessageW(hwnd, Win32Native.WM_KEYUP, new IntPtr(enterDef.Vk), BuildPostMessageLParam(enterDef, hkl, true, false));
                    }
                    else
                    {
                        Win32Native.PostMessageW(hwnd, Win32Native.WM_CHAR, new IntPtr(ch), new IntPtr(1));
                    }
                    i++;
                }
                if (r + 1 < reps && gapMs > 0)
                    Thread.Sleep(gapMs);
            }
            status = "OK";
            detail = $"Typed {keysOrText.Length} chars x{reps} (low-integrity PostMessageW fallback).";
            return true;
        }

        if (!PolicyGuard.NormalizeKeyCombo(keysOrText, out string canonical, out List<string> modifiers, out string mainKey, out string normErr))
        {
            status = "INVALID_KEY_SPEC";
            detail = normErr;
            return false;
        }

        KeyDef mainDef = KeyMap[mainKey];
        bool hasAlt = modifiers.Contains("Alt", StringComparer.OrdinalIgnoreCase);

        for (int r = 0; r < reps; r++)
        {
            if (IsKillOrPauseActive(stateDir, out status, out detail))
                return false;

            foreach (string mod in modifiers)
            {
                KeyDef modDef = KeyMap[mod];
                bool isAltMod = mod.Equals("Alt", StringComparison.OrdinalIgnoreCase);
                uint msgDown = isAltMod ? Win32Native.WM_SYSKEYDOWN : Win32Native.WM_KEYDOWN;
                Win32Native.PostMessageW(hwnd, msgDown, new IntPtr(modDef.Vk), BuildPostMessageLParam(modDef, hkl, false, hasAlt));
            }

            uint mainDown = hasAlt ? Win32Native.WM_SYSKEYDOWN : Win32Native.WM_KEYDOWN;
            uint mainUp = hasAlt ? Win32Native.WM_SYSKEYUP : Win32Native.WM_KEYUP;
            Win32Native.PostMessageW(hwnd, mainDown, new IntPtr(mainDef.Vk), BuildPostMessageLParam(mainDef, hkl, false, hasAlt));
            Win32Native.PostMessageW(hwnd, mainUp, new IntPtr(mainDef.Vk), BuildPostMessageLParam(mainDef, hkl, true, hasAlt));

            for (int i = modifiers.Count - 1; i >= 0; i--)
            {
                string mod = modifiers[i];
                KeyDef modDef = KeyMap[mod];
                bool isAltMod = mod.Equals("Alt", StringComparison.OrdinalIgnoreCase);
                uint msgUp = isAltMod ? Win32Native.WM_SYSKEYUP : Win32Native.WM_KEYUP;
                Win32Native.PostMessageW(hwnd, msgUp, new IntPtr(modDef.Vk), BuildPostMessageLParam(modDef, hkl, true, false));
            }

            if (r + 1 < reps && gapMs > 0)
                Thread.Sleep(gapMs);
        }

        status = "OK";
        detail = $"Sent '{canonical}' x{reps} (low-integrity PostMessageW fallback).";
        return true;
    }

    public static object RunHardwareStructSelfTest()
    {
        int structSize = Marshal.SizeOf<Win32Native.INPUT>();
        Win32Native.INPUT[] ctrlS = BuildChordInputs(IntPtr.Zero, new[] { "Ctrl" }, "S");
        Win32Native.INPUT[] del = BuildChordInputs(IntPtr.Zero, Array.Empty<string>(), "Delete");
        Win32Native.INPUT[] altLeft = BuildChordInputs(IntPtr.Zero, new[] { "Alt" }, "Left");
        List<Win32Native.INPUT[]> uni = BuildUnicodeTextChunks(IntPtr.Zero, "Xin chào Việt Nam 🚀");

        bool deleteHasExtended = del.Length == 2 &&
            (del[0].U.ki.dwFlags & Win32Native.KEYEVENTF_SCANCODE) != 0 &&
            (del[0].U.ki.dwFlags & Win32Native.KEYEVENTF_EXTENDEDKEY) != 0;

        bool altLeftHasExtended = altLeft.Length == 4 &&
            (altLeft[1].U.ki.dwFlags & Win32Native.KEYEVENTF_EXTENDEDKEY) != 0 &&
            (altLeft[2].U.ki.dwFlags & Win32Native.KEYEVENTF_EXTENDEDKEY) != 0;

        Win32Native.INPUT[] flat = uni.SelectMany(c => c).ToArray();
        bool surrogateOk = flat.Length >= 4 &&
            flat[^4].U.ki.wVk == 0 && flat[^4].U.ki.wScan == 0xD83D &&
            (flat[^4].U.ki.dwFlags & Win32Native.KEYEVENTF_KEYUP) == 0 &&
            (flat[^4].U.ki.dwFlags & Win32Native.KEYEVENTF_UNICODE) != 0 &&
            flat[^3].U.ki.wVk == 0 && flat[^3].U.ki.wScan == 0xDE80 &&
            (flat[^3].U.ki.dwFlags & Win32Native.KEYEVENTF_KEYUP) == 0 &&
            flat[^2].U.ki.wVk == 0 && flat[^2].U.ki.wScan == 0xD83D &&
            (flat[^2].U.ki.dwFlags & Win32Native.KEYEVENTF_KEYUP) != 0 &&
            flat[^1].U.ki.wVk == 0 && flat[^1].U.ki.wScan == 0xDE80 &&
            (flat[^1].U.ki.dwFlags & Win32Native.KEYEVENTF_KEYUP) != 0;

        var (winAltKLvl, winAltKReason) = PolicyGuard.ClassifyKeyboardAction(
            "notepad.exe", "notes", "", "Window", "", "hotkey", "Win+Alt+K");

        return new
        {
            ok = true,
            inputStructSize = structSize,
            ctrlSInputs = ctrlS.Length,
            deleteHasExtendedFlag = deleteHasExtended,
            altLeftHasExtendedFlag = altLeftHasExtended,
            unicodeSurrogateOrderOk = surrogateOk,
            policyWinAltKLevel = winAltKLvl,
            policyWinAltKReason = winAltKReason,
            keyMapCount = KeyMap.Count
        };
    }

    public static bool SendToFocusedWindow(
        IntPtr hwnd,
        string mode,
        string keysOrText,
        int repeat,
        int intervalMs,
        string? stateDir,
        out string status,
        out string detail)
    {
        string normMode = (mode ?? string.Empty).Trim().ToLowerInvariant();
        if (normMode == "key")
            normMode = "hotkey";

        int reps = Math.Clamp(repeat <= 0 ? 1 : repeat, 1, MaxRepeatCount);
        int gapMs = Math.Clamp(intervalMs < 0 ? 0 : intervalMs, 0, MaxIntervalMs);
        int cbSize = Marshal.SizeOf<Win32Native.INPUT>();

        if (normMode == "type_text")
        {
            string text = keysOrText ?? string.Empty;
            if (text.Length > MaxTextLength)
            {
                status = "TEXT_TOO_LONG";
                detail = $"Text length {text.Length} exceeds max {MaxTextLength} characters.";
                return false;
            }
            if (text.Length == 0)
            {
                status = "OK";
                detail = "Empty type_text (0 chars sent).";
                return true;
            }

            List<Win32Native.INPUT[]> chunks = BuildUnicodeTextChunks(hwnd, text);
            for (int r = 0; r < reps; r++)
            {
                foreach (Win32Native.INPUT[] chunk in chunks)
                {
                    if (IsKillOrPauseActive(stateDir, out status, out detail))
                        return false;

                    uint sent = Win32Native.SendInput((uint)chunk.Length, chunk, cbSize);
                    if (sent != (uint)chunk.Length)
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (sent == 0 && err == 5 && IsLowIntegritySandboxTarget(hwnd))
                        {
                            return PostMessageFallback(hwnd, normMode, text, reps - r, gapMs, stateDir, out status, out detail);
                        }
                        status = "SENDINPUT_BLOCKED";
                        detail = $"SendInput(UNICODE) sent {sent}/{chunk.Length} events (win32={err}).";
                        return false;
                    }
                }
                if (r + 1 < reps && gapMs > 0)
                    Thread.Sleep(gapMs);
            }

            status = "OK";
            detail = $"Typed {text.Length} chars x{reps}.";
            return true;
        }

        if (normMode is not ("press_key" or "hotkey"))
        {
            status = "UNSUPPORTED_ACTION";
            detail = $"Unsupported keyboard mode '{mode}'.";
            return false;
        }

        if (!PolicyGuard.NormalizeKeyCombo(keysOrText, out string canonical, out List<string> modifiers, out string mainKey, out string normErr))
        {
            status = "INVALID_KEY_SPEC";
            detail = normErr;
            return false;
        }

        Win32Native.INPUT[] chord = BuildChordInputs(hwnd, modifiers, mainKey);
        bool forceRelease = false;
        try
        {
            for (int r = 0; r < reps; r++)
            {
                if (IsKillOrPauseActive(stateDir, out status, out detail))
                {
                    forceRelease = true;
                    return false;
                }

                uint sent = Win32Native.SendInput((uint)chord.Length, chord, cbSize);
                if (sent != (uint)chord.Length)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (sent == 0 && err == 5 && IsLowIntegritySandboxTarget(hwnd))
                    {
                        return PostMessageFallback(hwnd, normMode, keysOrText, reps - r, gapMs, stateDir, out status, out detail);
                    }
                    forceRelease = true;
                    status = "SENDINPUT_BLOCKED";
                    detail = $"SendInput('{canonical}') sent {sent}/{chord.Length} events (win32={err}).";
                    return false;
                }

                if (r + 1 < reps && gapMs > 0)
                    Thread.Sleep(gapMs);
            }

            status = "OK";
            detail = $"Sent '{canonical}' x{reps}.";
            return true;
        }
        finally
        {
            ReleaseModifiersSafely(hwnd, modifiers, forceRelease: forceRelease);
        }
    }

    public static ActionResult ExecuteKeyAction(KeyActionRequest req)
    {
        var sw = Stopwatch.StartNew();

        // 1. Check Kill-Switch & PAUSED_FOR_HUMAN
        if (IsKillOrPauseActive(req.StateDir, out string killStatus, out string killDetail))
        {
            return new ActionResult(false, killStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), killDetail);
        }

        // 1b. Optional Global System Hotkey path (no target HWND required; e.g., Ctrl+Shift+Esc, Win, Win+R)
        string normModePre = (req.Mode ?? string.Empty).Trim().ToLowerInvariant();
        if (normModePre == "key") normModePre = "hotkey";
        if (req.AllowGlobal && string.IsNullOrWhiteSpace(req.Hwnd) && normModePre is "hotkey" or "press_key")
        {
            string gKeys = req.KeysOrText ?? string.Empty;
            if (!PolicyGuard.NormalizeKeyCombo(gKeys, out _, out _, out _, out string gNormErr))
            {
                return new ActionResult(false, "INVALID_KEY_SPEC", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), gNormErr);
            }

            if (PipSessionService.TryLoadVerifiedSession(req.StateDir, out var pipSess, out string pStatus, out string pDetail))
            {
                if (pipSess != null && pipSess.Active)
                {
                    return new ActionResult(false, "PIP_ISOLATION_VIOLATION", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                        "Global system hotkeys are blocked while PiP isolation is active.");
                }
            }
            else
            {
                return new ActionResult(false, pStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), pDetail);
            }

            var (gLevel, gReason) = PolicyGuard.ClassifyKeyboardAction(
                string.Empty, string.Empty, string.Empty, "Global", string.Empty, normModePre, gKeys, req.StateDir);
            if (gLevel == "L3")
            {
                return new ActionResult(false, "DENIED_L3", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), gReason);
            }
            if (gLevel == "L2" && !req.Approved)
            {
                return new ActionResult(false, "HALTED_L2_CONFIRM_REQUIRED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), gReason);
            }

            if (!SendToFocusedWindow(IntPtr.Zero, normModePre, gKeys, req.Repeat, req.IntervalMs, req.StateDir, out string gStatus, out string gDetail))
            {
                return new ActionResult(false, gStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), gDetail);
            }
            return new ActionResult(true, "OK", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), gDetail);
        }

        // 2. Validate HWND + ExpectedPid
        IntPtr hwnd;
        try
        {
            hwnd = UiaService.ParseHwnd(req.Hwnd);
        }
        catch (Exception ex)
        {
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), ex.Message);
        }

        if (hwnd == IntPtr.Zero || !Win32Native.IsWindow(hwnd))
        {
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                "Target HWND is no longer a valid window.");
        }

        Win32Native.GetWindowThreadProcessId(hwnd, out uint actualPid);
        if (req.ExpectedPid > 0 && (int)actualPid != req.ExpectedPid)
        {
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"PID mismatch: expected {req.ExpectedPid}, actual {actualPid}.");
        }

        // 3. UIPI integrity check
        int myRid = Win32Native.GetCurrentIntegrityRid();
        int targetRid = Win32Native.GetProcessIntegrityRid((int)actualPid);
        if (myRid >= 0 && targetRid > myRid)
        {
            return new ActionResult(false, "UIPI_DENIED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Executor integrity {Win32Native.IntegrityRidToName(myRid)} < target {Win32Native.IntegrityRidToName(targetRid)}.");
        }

        // 4. PiP Isolation Window/PID Fence
        if (!PipSessionService.ValidateWindowAccess(req.StateDir, hwnd, (int)actualPid, out string pipStatus, out string pipDetail))
        {
            return new ActionResult(false, pipStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), pipDetail);
        }

        // 5. Window-level L3 & Mode Syntax Validation
        string winProcName = Win32Native.SafeGetProcessName((int)actualPid);
        string winTitle = Win32Native.SafeGetWindowText(hwnd);
        if (PolicyGuard.IsL3Window(winProcName, winTitle, req.StateDir))
        {
            return new ActionResult(false, "DENIED_L3", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                "L3_SENSITIVE_WINDOW blocked by native keyboard engine.");
        }

        string normMode = (req.Mode ?? string.Empty).Trim().ToLowerInvariant();
        if (normMode == "key") normMode = "hotkey";
        string keysOrText = req.KeysOrText ?? string.Empty;

        if (normMode == "type_text")
        {
            if (keysOrText.Length > MaxTextLength)
            {
                return new ActionResult(false, "TEXT_TOO_LONG", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    $"Text length {keysOrText.Length} exceeds max {MaxTextLength}.");
            }
        }
        else if (normMode is "press_key" or "hotkey")
        {
            if (!PolicyGuard.NormalizeKeyCombo(keysOrText, out _, out _, out _, out string normErr))
            {
                return new ActionResult(false, "INVALID_KEY_SPEC", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), normErr);
            }
        }
        else
        {
            return new ActionResult(false, "UNSUPPORTED_ACTION", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Unsupported keyboard mode '{req.Mode}'.");
        }

        // 6. Native Keyboard L0-L3 Policy Gate
        var (policyLevel, policyReason) = PolicyGuard.ClassifyKeyboardAction(
            winProcName,
            winTitle,
            string.Empty,
            "Window",
            string.Empty,
            normMode,
            keysOrText,
            req.StateDir);

        if (policyLevel == "L3")
        {
            return new ActionResult(false, "DENIED_L3", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), policyReason);
        }
        if (policyLevel == "L2" && !req.Approved)
        {
            return new ActionResult(false, "HALTED_L2_CONFIRM_REQUIRED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), policyReason);
        }

        // 7. Foreground / Activation Guard
        if (!EnsureTargetForeground(hwnd, req.RequireForeground, req.AllowActivate, out string fgStatus, out string fgDetail))
        {
            return new ActionResult(false, fgStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), fgDetail);
        }

        // 8. Optional Pre-Snapshot (only when SettleTimeoutMs > 0)
        AutomationElement? windowEl = null;
        SnapshotDto? preSnap = null;
        string preHash = string.Empty;
        if (req.SettleTimeoutMs > 0)
        {
            try
            {
                windowEl = AutomationElement.FromHandle(hwnd);
                preSnap = UiaService.ScanWindowCached(windowEl);
                preHash = preSnap.TreeHash;
            }
            catch
            {
                preSnap = null;
            }
        }

        // 9. Atomic SendInput Execution
        if (!SendToFocusedWindow(hwnd, normMode, keysOrText, req.Repeat, req.IntervalMs, req.StateDir, out string sendStatus, out string sendDetail))
        {
            return new ActionResult(false, sendStatus, preHash, preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), sendDetail);
        }

        // 10. Fast settle diff check (skipped completely when SettleTimeoutMs <= 0 for <20ms latency)
        if (req.SettleTimeoutMs <= 0 || windowEl == null || preSnap == null)
        {
            return new ActionResult(true, "OK", preHash, preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), sendDetail);
        }

        int maxWaitMs = Math.Clamp(req.SettleTimeoutMs, 20, 2000);
        int[] pollDelays = { 8, 15, 25, 40, 60 };
        int pollIdx = 0;
        var waitSw = Stopwatch.StartNew();
        SnapshotDto postSnap = preSnap;
        string postHash = preHash;

        while (waitSw.ElapsedMilliseconds < maxWaitMs)
        {
            Thread.Sleep(pollDelays[Math.Min(pollIdx++, pollDelays.Length - 1)]);
            try
            {
                if (!Win32Native.IsWindow(hwnd))
                    return new ActionResult(true, "CHANGED", preHash, "WINDOW_CLOSED", Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Window closed after key action.");

                postSnap = UiaService.ScanWindowCached(windowEl);
                postHash = postSnap.TreeHash;
                if (postHash != preHash)
                {
                    var modalCond = new AndCondition(
                        new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window),
                        new PropertyCondition(WindowPattern.IsModalProperty, true));
                    var modalEl = windowEl.FindFirst(TreeScope.Children, modalCond);
                    if (modalEl != null)
                        return new ActionResult(true, "BLOCKED_MODAL", preHash, postHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Modal dialog detected after key action.", postSnap);

                    return new ActionResult(true, "CHANGED", preHash, postHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), sendDetail, postSnap);
                }
            }
            catch { }
        }

        return new ActionResult(true, "NO_EFFECT", preHash, postHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), sendDetail, postSnap);
    }
}
