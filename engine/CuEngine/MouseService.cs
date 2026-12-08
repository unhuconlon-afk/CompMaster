using System.Diagnostics;
using System.Runtime.InteropServices;

namespace CuEngine;

internal static class MouseService
{
    private const int DefaultDragSteps = 10;
    private const int MinDragSteps = 2;
    private const int MaxDragSteps = 30;
    private const int DragStepDelayMs = 12;
    private const int WheelDeltaUnit = 120;

    private static readonly HashSet<string> SupportedActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "move", "hover", "click", "left_click", "right_click", "double_click", "middle_click", "drag", "scroll"
    };

    private static IntPtr ResolveRootWindowAtPoint(int x, int y)
    {
        IntPtr hit = Win32Native.WindowFromPoint(new Win32Native.POINT { X = x, Y = y });
        if (hit == IntPtr.Zero)
            return IntPtr.Zero;
        IntPtr root = Win32Native.GetAncestor(hit, Win32Native.GA_ROOT);
        return root != IntPtr.Zero ? root : hit;
    }

    private static bool ValidatePointSafety(
        int x,
        int y,
        IntPtr explicitHwnd,
        int expectedPid,
        string? stateDir,
        out IntPtr resolvedRootHwnd,
        out string status,
        out string detail)
    {
        resolvedRootHwnd = explicitHwnd != IntPtr.Zero ? explicitHwnd : ResolveRootWindowAtPoint(x, y);
        if (resolvedRootHwnd == IntPtr.Zero || !Win32Native.IsWindow(resolvedRootHwnd))
        {
            // No window beneath cursor (e.g., empty desktop area); allow only when PiP isolation is inactive.
            if (!PipSessionService.ValidateWindowAccess(stateDir, IntPtr.Zero, 0, out status, out detail))
                return false;
            status = "OK";
            detail = string.Empty;
            return true;
        }

        Win32Native.GetWindowThreadProcessId(resolvedRootHwnd, out uint actualPid);
        if (explicitHwnd != IntPtr.Zero && expectedPid > 0 && (int)actualPid != expectedPid)
        {
            status = "TOCTOU_WINDOW_SWAPPED";
            detail = $"PID mismatch: expected {expectedPid}, actual {actualPid}.";
            return false;
        }

        int myRid = Win32Native.GetCurrentIntegrityRid();
        int targetRid = Win32Native.GetProcessIntegrityRid((int)actualPid);
        if (myRid >= 0 && targetRid > myRid)
        {
            status = "UIPI_DENIED";
            detail = $"Target window '{Win32Native.SafeGetProcessName((int)actualPid)}' runs at {Win32Native.IntegrityRidToName(targetRid)} integrity (> executor {Win32Native.IntegrityRidToName(myRid)}). Elevate via cu_control(action='elevate', approved=true).";
            return false;
        }

        if (!PipSessionService.ValidateWindowAccess(stateDir, resolvedRootHwnd, (int)actualPid, out status, out detail))
            return false;

        string proc = Win32Native.SafeGetProcessName((int)actualPid);
        string title = Win32Native.SafeGetWindowText(resolvedRootHwnd);
        if (PolicyGuard.IsL3Window(proc, title, stateDir))
        {
            status = "DENIED_L3";
            detail = $"L3 sensitive or protected window blocked: '{proc}'.";
            return false;
        }

        status = "OK";
        detail = string.Empty;
        return true;
    }

    private static Win32Native.INPUT MakeMouseInput(int screenX, int screenY, uint flags, uint mouseData = 0)
    {
        var (nx, ny) = Win32Native.NormalizeVirtualDesktopPoint(screenX, screenY);
        return new Win32Native.INPUT
        {
            type = Win32Native.INPUT_MOUSE,
            U = new Win32Native.INPUTUNION
            {
                mi = new Win32Native.MOUSEINPUT
                {
                    dx = nx,
                    dy = ny,
                    mouseData = mouseData,
                    dwFlags = flags | Win32Native.MOUSEEVENTF_ABSOLUTE | Win32Native.MOUSEEVENTF_VIRTUALDESK,
                    time = 0,
                    dwExtraInfo = IntPtr.Zero
                }
            }
        };
    }

    private static bool SendMouseBatch(Win32Native.INPUT[] inputs, out int win32Err)
    {
        int cbSize = Marshal.SizeOf<Win32Native.INPUT>();
        uint sent = Win32Native.SendInput((uint)inputs.Length, inputs, cbSize);
        if (sent == (uint)inputs.Length)
        {
            win32Err = 0;
            return true;
        }
        win32Err = Marshal.GetLastWin32Error();
        return false;
    }

    private static bool PostMessageMouseFallback(
        IntPtr rootHwnd,
        string normAction,
        int x,
        int y,
        int endX,
        int endY,
        int delta,
        out string status,
        out string detail)
    {
        if (rootHwnd == IntPtr.Zero || !Win32Native.IsWindow(rootHwnd))
        {
            status = "SENDINPUT_BLOCKED";
            detail = "No valid Low-Integrity target window for PostMessage mouse fallback.";
            return false;
        }

        static (IntPtr target, IntPtr lParam) ResolveClientTarget(IntPtr root, int sx, int sy)
        {
            var pt = new Win32Native.POINT { X = sx, Y = sy };
            Win32Native.ScreenToClient(root, ref pt);
            IntPtr tgt = root;
            var tgtPt = pt;
            IntPtr child = Win32Native.ChildWindowFromPointEx(root, pt, Win32Native.CWP_SKIPINVISIBLE | Win32Native.CWP_SKIPDISABLED);
            if (child != IntPtr.Zero && child != root)
            {
                var cpt = new Win32Native.POINT { X = sx, Y = sy };
                if (Win32Native.ScreenToClient(child, ref cpt))
                {
                    tgt = child;
                    tgtPt = cpt;
                }
            }
            IntPtr lp = new IntPtr(((tgtPt.Y & 0xFFFF) << 16) | (tgtPt.X & 0xFFFF));
            return (tgt, lp);
        }

        var (tgt, lParam) = ResolveClientTarget(rootHwnd, x, y);
        switch (normAction)
        {
            case "move":
            case "hover":
                Win32Native.PostMessageW(tgt, Win32Native.WM_MOUSEMOVE, IntPtr.Zero, lParam);
                break;
            case "click":
            case "left_click":
                Win32Native.PostMessageW(tgt, Win32Native.WM_MOUSEMOVE, IntPtr.Zero, lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_LBUTTONDOWN, new IntPtr(Win32Native.MK_LBUTTON), lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_LBUTTONUP, IntPtr.Zero, lParam);
                break;
            case "right_click":
                Win32Native.PostMessageW(tgt, Win32Native.WM_MOUSEMOVE, IntPtr.Zero, lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_RBUTTONDOWN, new IntPtr(Win32Native.MK_RBUTTON), lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_RBUTTONUP, IntPtr.Zero, lParam);
                break;
            case "double_click":
                Win32Native.PostMessageW(tgt, Win32Native.WM_MOUSEMOVE, IntPtr.Zero, lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_LBUTTONDOWN, new IntPtr(Win32Native.MK_LBUTTON), lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_LBUTTONUP, IntPtr.Zero, lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_LBUTTONDBLCLK, new IntPtr(Win32Native.MK_LBUTTON), lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_LBUTTONUP, IntPtr.Zero, lParam);
                break;
            case "middle_click":
                Win32Native.PostMessageW(tgt, Win32Native.WM_MOUSEMOVE, IntPtr.Zero, lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_MBUTTONDOWN, new IntPtr(Win32Native.MK_MBUTTON), lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_MBUTTONUP, IntPtr.Zero, lParam);
                break;
            case "drag":
            {
                var (_, endLp) = ResolveClientTarget(rootHwnd, endX, endY);
                Win32Native.PostMessageW(tgt, Win32Native.WM_MOUSEMOVE, IntPtr.Zero, lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_LBUTTONDOWN, new IntPtr(Win32Native.MK_LBUTTON), lParam);
                Win32Native.PostMessageW(tgt, Win32Native.WM_MOUSEMOVE, new IntPtr(Win32Native.MK_LBUTTON), endLp);
                Win32Native.PostMessageW(tgt, Win32Native.WM_LBUTTONUP, IntPtr.Zero, endLp);
                break;
            }
            case "scroll":
            {
                int wParamVal = ((delta * WheelDeltaUnit) & 0xFFFF) << 16;
                IntPtr screenLp = new IntPtr(((y & 0xFFFF) << 16) | (x & 0xFFFF));
                Win32Native.PostMessageW(tgt, Win32Native.WM_MOUSEWHEEL, new IntPtr(wParamVal), screenLp);
                break;
            }
        }

        status = "OK";
        detail = $"Mouse '{normAction}' at ({x},{y}) via low-integrity PostMessageW fallback.";
        return true;
    }

    public static bool DispatchMouseAtPoint(
        IntPtr targetRootHwnd,
        string action,
        int x,
        int y,
        int endX,
        int endY,
        int delta,
        bool horizontal,
        int steps,
        string? stateDir,
        out string status,
        out string detail)
    {
        string norm = (action ?? string.Empty).Trim().ToLowerInvariant();
        if (!SupportedActions.Contains(norm))
        {
            status = "UNSUPPORTED_ACTION";
            detail = $"Unsupported mouse action '{action}'.";
            return false;
        }

        if (KeyboardService.IsKillOrPauseActive(stateDir, out status, out detail))
            return false;

        try
        {
            switch (norm)
            {
                case "move":
                case "hover":
                {
                    var batch = new[] { MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_MOVE) };
                    if (!SendMouseBatch(batch, out int err))
                        return HandleSendFailure(targetRootHwnd, norm, x, y, endX, endY, delta, err, out status, out detail);
                    break;
                }

                case "click":
                case "left_click":
                {
                    var batch = new[]
                    {
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_MOVE),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_LEFTDOWN),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_LEFTUP),
                    };
                    if (!SendMouseBatch(batch, out int err))
                        return HandleSendFailure(targetRootHwnd, norm, x, y, endX, endY, delta, err, out status, out detail);
                    break;
                }

                case "right_click":
                {
                    var batch = new[]
                    {
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_MOVE),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_RIGHTDOWN),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_RIGHTUP),
                    };
                    if (!SendMouseBatch(batch, out int err))
                        return HandleSendFailure(targetRootHwnd, norm, x, y, endX, endY, delta, err, out status, out detail);
                    break;
                }

                case "double_click":
                {
                    var click1 = new[]
                    {
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_MOVE),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_LEFTDOWN),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_LEFTUP),
                    };
                    if (!SendMouseBatch(click1, out int err1))
                        return HandleSendFailure(targetRootHwnd, norm, x, y, endX, endY, delta, err1, out status, out detail);
                    Thread.Sleep(40);
                    if (KeyboardService.IsKillOrPauseActive(stateDir, out status, out detail))
                        return false;
                    var click2 = new[]
                    {
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_LEFTDOWN),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_LEFTUP),
                    };
                    if (!SendMouseBatch(click2, out int err2))
                        return HandleSendFailure(targetRootHwnd, norm, x, y, endX, endY, delta, err2, out status, out detail);
                    break;
                }

                case "middle_click":
                {
                    var batch = new[]
                    {
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_MOVE),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_MIDDLEDOWN),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_MIDDLEUP),
                    };
                    if (!SendMouseBatch(batch, out int err))
                        return HandleSendFailure(targetRootHwnd, norm, x, y, endX, endY, delta, err, out status, out detail);
                    break;
                }

                case "drag":
                {
                    int dragSteps = Math.Clamp(steps <= 0 ? DefaultDragSteps : steps, MinDragSteps, MaxDragSteps);
                    var startPress = new[]
                    {
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_MOVE),
                        MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_LEFTDOWN),
                    };
                    if (!SendMouseBatch(startPress, out int err))
                        return HandleSendFailure(targetRootHwnd, norm, x, y, endX, endY, delta, err, out status, out detail);

                    for (int s = 1; s <= dragSteps; s++)
                    {
                        if (KeyboardService.IsKillOrPauseActive(stateDir, out status, out detail))
                            return false;
                        double t = (double)s / dragSteps;
                        int ix = (int)Math.Round(x + (endX - x) * t);
                        int iy = (int)Math.Round(y + (endY - y) * t);
                        SendMouseBatch(new[] { MakeMouseInput(ix, iy, Win32Native.MOUSEEVENTF_MOVE) }, out _);
                        Thread.Sleep(DragStepDelayMs);
                    }

                    SendMouseBatch(new[] { MakeMouseInput(endX, endY, Win32Native.MOUSEEVENTF_LEFTUP) }, out _);
                    break;
                }

                case "scroll":
                {
                    uint wheelFlag = horizontal ? Win32Native.MOUSEEVENTF_HWHEEL : Win32Native.MOUSEEVENTF_WHEEL;
                    uint wheelData = unchecked((uint)(delta * WheelDeltaUnit));
                    var batch = (x != 0 || y != 0)
                        ? new[]
                        {
                            MakeMouseInput(x, y, Win32Native.MOUSEEVENTF_MOVE),
                            MakeMouseInput(x, y, wheelFlag, wheelData),
                        }
                        : new[]
                        {
                            new Win32Native.INPUT
                            {
                                type = Win32Native.INPUT_MOUSE,
                                U = new Win32Native.INPUTUNION
                                {
                                    mi = new Win32Native.MOUSEINPUT { dwFlags = wheelFlag, mouseData = wheelData }
                                }
                            }
                        };
                    if (!SendMouseBatch(batch, out int err))
                        return HandleSendFailure(targetRootHwnd, norm, x, y, endX, endY, delta, err, out status, out detail);
                    break;
                }
            }

            status = "OK";
            detail = norm == "drag"
                ? $"Mouse 'drag' from ({x},{y}) to ({endX},{endY})."
                : norm == "scroll"
                    ? $"Mouse 'scroll' delta={delta} (horizontal={horizontal}) at ({x},{y})."
                    : $"Mouse '{norm}' at ({x},{y}).";
            return true;
        }
        finally
        {
            if (norm is "click" or "left_click" or "right_click" or "double_click" or "middle_click" or "drag")
                Win32Native.ReleaseMouseButtonsSafely();
        }
    }

    private static bool HandleSendFailure(
        IntPtr targetRootHwnd,
        string normAction,
        int x,
        int y,
        int endX,
        int endY,
        int delta,
        int win32Err,
        out string status,
        out string detail)
    {
        if (win32Err == 5 && targetRootHwnd != IntPtr.Zero && KeyboardService.IsLowIntegritySandboxTarget(targetRootHwnd))
        {
            return PostMessageMouseFallback(targetRootHwnd, normAction, x, y, endX, endY, delta, out status, out detail);
        }
        status = "SENDINPUT_BLOCKED";
        detail = $"SendInput(MOUSE:{normAction}) failed (win32={win32Err}).";
        return false;
    }

    public static ActionResult ExecuteMouseAction(MouseActionRequest req)
    {
        var sw = Stopwatch.StartNew();

        if (KeyboardService.IsKillOrPauseActive(req.StateDir, out string killStatus, out string killDetail))
            return new ActionResult(false, killStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), killDetail);

        string norm = (req.Action ?? string.Empty).Trim().ToLowerInvariant();
        if (!SupportedActions.Contains(norm))
        {
            return new ActionResult(false, "UNSUPPORTED_ACTION", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Unsupported mouse action '{req.Action}'.");
        }

        IntPtr explicitHwnd = IntPtr.Zero;
        if (!string.IsNullOrWhiteSpace(req.Hwnd))
        {
            try
            {
                explicitHwnd = UiaService.ParseHwnd(req.Hwnd);
            }
            catch (Exception ex)
            {
                return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), ex.Message);
            }
            if (explicitHwnd == IntPtr.Zero || !Win32Native.IsWindow(explicitHwnd))
            {
                return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    "Target HWND is no longer a valid window.");
            }
        }

        if (!ValidatePointSafety(req.X, req.Y, explicitHwnd, req.ExpectedPid, req.StateDir, out IntPtr rootHwnd, out string s1, out string d1))
            return new ActionResult(false, s1, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), d1);

        if (norm == "drag")
        {
            if (!ValidatePointSafety(req.EndX, req.EndY, explicitHwnd, req.ExpectedPid, req.StateDir, out _, out string s2, out string d2))
                return new ActionResult(false, s2, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), d2);
        }

        if (req.RequireForeground && rootHwnd != IntPtr.Zero)
        {
            IntPtr fg = Win32Native.GetForegroundWindow();
            IntPtr fgRoot = fg != IntPtr.Zero ? Win32Native.GetAncestor(fg, Win32Native.GA_ROOT) : IntPtr.Zero;
            if (fg != rootHwnd && fgRoot != rootHwnd)
            {
                return new ActionResult(false, "TOCTOU_FOCUS_CHANGED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    "Foreground window does not match target mouse window.");
            }
        }

        if (!DispatchMouseAtPoint(rootHwnd, norm, req.X, req.Y, req.EndX, req.EndY, req.Delta, req.Horizontal, req.Steps, req.StateDir, out string mStatus, out string mDetail))
            return new ActionResult(false, mStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), mDetail);

        return new ActionResult(true, mStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), mDetail);
    }

    public static object RunHardwareStructSelfTest()
    {
        int structSize = Marshal.SizeOf<Win32Native.INPUT>();
        int vx = Win32Native.GetSystemMetrics(76);
        int vy = Win32Native.GetSystemMetrics(77);
        int vw = Math.Max(2, Win32Native.GetSystemMetrics(78));
        int vh = Math.Max(2, Win32Native.GetSystemMetrics(79));
        var origin = Win32Native.NormalizeVirtualDesktopPoint(vx, vy);
        var maxPt = Win32Native.NormalizeVirtualDesktopPoint(vx + vw - 1, vy + vh - 1);

        var clickInputs = new[]
        {
            MakeMouseInput(vx + 10, vy + 10, Win32Native.MOUSEEVENTF_MOVE),
            MakeMouseInput(vx + 10, vy + 10, Win32Native.MOUSEEVENTF_LEFTDOWN),
            MakeMouseInput(vx + 10, vy + 10, Win32Native.MOUSEEVENTF_LEFTUP),
        };
        var rightInputs = new[]
        {
            MakeMouseInput(vx + 20, vy + 20, Win32Native.MOUSEEVENTF_MOVE),
            MakeMouseInput(vx + 20, vy + 20, Win32Native.MOUSEEVENTF_RIGHTDOWN),
            MakeMouseInput(vx + 20, vy + 20, Win32Native.MOUSEEVENTF_RIGHTUP),
        };
        var wheelInput = MakeMouseInput(vx + 20, vy + 20, Win32Native.MOUSEEVENTF_WHEEL, unchecked((uint)(-3 * WheelDeltaUnit)));

        return new
        {
            ok = structSize == 40 && origin == (0, 0) && maxPt == (65535, 65535),
            inputStructSize = structSize,
            virtualOriginNorm = new { x = origin.NormX, y = origin.NormY },
            virtualMaxNorm = new { x = maxPt.NormX, y = maxPt.NormY },
            clickEvents = clickInputs.Length,
            rightClickHasRightFlags =
                (rightInputs[1].U.mi.dwFlags & Win32Native.MOUSEEVENTF_RIGHTDOWN) != 0 &&
                (rightInputs[2].U.mi.dwFlags & Win32Native.MOUSEEVENTF_RIGHTUP) != 0,
            wheelDataSignedInt = unchecked((int)wheelInput.U.mi.mouseData) == -360
        };
    }
}
