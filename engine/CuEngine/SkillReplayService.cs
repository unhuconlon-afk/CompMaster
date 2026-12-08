using System.Diagnostics;
using System.IO;
using System.Windows.Automation;

namespace CuEngine;

internal static class SkillReplayService
{
    [ThreadStatic]
    private static CacheRequest? t_replayCacheRequest;

    private static CacheRequest GetReplayCacheRequest()
    {
        if (t_replayCacheRequest != null)
            return t_replayCacheRequest;

        var req = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            AutomationElementMode = AutomationElementMode.Full
        };
        req.Add(AutomationElement.ControlTypeProperty);
        req.Add(AutomationElement.AutomationIdProperty);
        req.Add(AutomationElement.NameProperty);
        req.Add(AutomationElement.ClassNameProperty);
        req.Add(AutomationElement.BoundingRectangleProperty);
        req.Add(AutomationElement.IsEnabledProperty);
        t_replayCacheRequest = req;
        return req;
    }

    private static (AutomationElement? Element, string Strategy) LocateElementFast(
        AutomationElement window,
        RectDto winBounds,
        DurableLocatorDto locator)
    {
        using (GetReplayCacheRequest().Activate())
        {
            var expectedCt = UiaService.TryParseControlType(locator.ControlType);

            // Strategy 1: Targeted AutomationId lookup (~2-8ms, no full-tree scan).
            // If AutomationId is specified and missing, return null immediately so Python SelfHealer
            // runs deterministically, enforces L2/L3 heal refusal, and updates/re-signs the skill.
            if (!string.IsNullOrWhiteSpace(locator.AutomationId))
            {
                System.Windows.Automation.Condition cond = new PropertyCondition(
                    AutomationElement.AutomationIdProperty,
                    locator.AutomationId);
                if (expectedCt != null)
                {
                    cond = new AndCondition(
                        cond,
                        new PropertyCondition(AutomationElement.ControlTypeProperty, expectedCt));
                }

                var byId = window.FindFirst(TreeScope.Descendants, cond);
                if (byId != null)
                    return (byId, "automation_id");

                return (null, "none");
            }

            // Strategy 2: Name + ControlType + closest normalized (RelX, RelY) anchor
            // (used only when AutomationId is empty).
            if (!string.IsNullOrWhiteSpace(locator.Name))
            {
                System.Windows.Automation.Condition cond = new PropertyCondition(
                    AutomationElement.NameProperty,
                    locator.Name);
                if (expectedCt != null)
                {
                    cond = new AndCondition(
                        cond,
                        new PropertyCondition(AutomationElement.ControlTypeProperty, expectedCt));
                }

                var matches = window.FindAll(TreeScope.Descendants, cond);
                var candidates = new List<(AutomationElement El, double Dist)>();
                double winW = Math.Max(1.0, winBounds.W);
                double winH = Math.Max(1.0, winBounds.H);

                for (int i = 0; i < matches.Count; i++)
                {
                    try
                    {
                        var el = matches[i];
                        var c = el.Cached;
                        if (!c.IsEnabled) continue;
                        var b = UiaService.ToRectDto(c.BoundingRectangle);
                        double relX = ((b.X + b.W * 0.5) - winBounds.X) / winW;
                        double relY = ((b.Y + b.H * 0.5) - winBounds.Y) / winH;
                        double dist = (locator.RelX >= 0 && locator.RelY >= 0)
                            ? Math.Sqrt(Math.Pow(relX - locator.RelX, 2) + Math.Pow(relY - locator.RelY, 2))
                            : 0.0;
                        candidates.Add((el, dist));
                    }
                    catch
                    {
                        // Skip stale nodes.
                    }
                }

                if (candidates.Count == 1)
                {
                    if (locator.RelX < 0 || locator.RelY < 0 || candidates[0].Dist <= 0.25)
                        return (candidates[0].El, "name_role_anchor");
                }
                else if (candidates.Count > 1 && locator.RelX >= 0 && locator.RelY >= 0)
                {
                    var ordered = candidates.OrderBy(c => c.Dist).ToList();
                    if (ordered[0].Dist <= 0.25)
                        return (ordered[0].El, "name_role_anchor");
                }
            }
        }

        return (null, "none");
    }

    private static AutomationElement? FindByIdAndType(AutomationElement window, string? automationId, string? controlType)
    {
        if (string.IsNullOrWhiteSpace(automationId))
            return null;

        System.Windows.Automation.Condition cond = new PropertyCondition(
            AutomationElement.AutomationIdProperty,
            automationId);
        var ct = UiaService.TryParseControlType(controlType);
        if (ct != null)
        {
            cond = new AndCondition(cond, new PropertyCondition(AutomationElement.ControlTypeProperty, ct));
        }
        return window.FindFirst(TreeScope.Descendants, cond);
    }

    private static (bool Passed, string Detail) EvaluatePostconditionOnce(
        AutomationElement window,
        PostconditionDto pc,
        string? preHash)
    {
        string kind = (pc.Kind ?? string.Empty).Trim().ToLowerInvariant();
        string expected = pc.Expected ?? string.Empty;

        switch (kind)
        {
            case "element_exists":
            {
                if (!string.IsNullOrWhiteSpace(pc.AutomationId))
                {
                    var el = FindByIdAndType(window, pc.AutomationId, pc.ControlType);
                    return el != null
                        ? (true, $"Element '{pc.AutomationId}' exists.")
                        : (false, $"Element '{pc.AutomationId}' not found.");
                }
                var snap = UiaService.ScanWindowCached(window);
                bool exists = snap.Elements.Any(e =>
                    (string.IsNullOrWhiteSpace(pc.ControlType) || string.Equals(e.ControlType, pc.ControlType, StringComparison.OrdinalIgnoreCase)) &&
                    (string.IsNullOrWhiteSpace(expected) || e.Name.Contains(expected, StringComparison.OrdinalIgnoreCase)));
                return exists
                    ? (true, $"Element matching '{expected}' exists.")
                    : (false, $"Element matching '{expected}' not found.");
            }

            case "element_gone":
            {
                if (!string.IsNullOrWhiteSpace(pc.AutomationId))
                {
                    var el = FindByIdAndType(window, pc.AutomationId, pc.ControlType);
                    return el == null
                        ? (true, $"Element '{pc.AutomationId}' is gone.")
                        : (false, $"Element '{pc.AutomationId}' still exists.");
                }
                var snap = UiaService.ScanWindowCached(window);
                bool exists = snap.Elements.Any(e =>
                    (string.IsNullOrWhiteSpace(pc.ControlType) || string.Equals(e.ControlType, pc.ControlType, StringComparison.OrdinalIgnoreCase)) &&
                    (string.IsNullOrWhiteSpace(expected) || e.Name.Contains(expected, StringComparison.OrdinalIgnoreCase)));
                return !exists
                    ? (true, $"Element matching '{expected}' is gone.")
                    : (false, $"Element matching '{expected}' still exists.");
            }

            case "value_equals":
            {
                var el = FindByIdAndType(window, pc.AutomationId, pc.ControlType);
                if (el == null)
                    return (false, $"Element '{pc.AutomationId}' not found for value_equals.");
                string actual = string.Empty;
                if (el.TryGetCurrentPattern(ValuePattern.Pattern, out object valObj))
                    actual = ((ValuePattern)valObj).Current.Value ?? string.Empty;
                else
                    actual = el.Current.Name ?? string.Empty;

                return string.Equals(actual, expected, StringComparison.Ordinal)
                    ? (true, $"Value equals '{expected}'.")
                    : (false, $"Expected value '{expected}', actual '{actual}'.");
            }

            case "text_contains":
            {
                if (!string.IsNullOrWhiteSpace(pc.AutomationId))
                {
                    var el = FindByIdAndType(window, pc.AutomationId, pc.ControlType);
                    if (el == null)
                        return (false, $"Element '{pc.AutomationId}' not found for text_contains.");
                    string name = el.Current.Name ?? string.Empty;
                    string val = string.Empty;
                    if (el.TryGetCurrentPattern(ValuePattern.Pattern, out object valObj))
                        val = ((ValuePattern)valObj).Current.Value ?? string.Empty;
                    bool ok = name.Contains(expected, StringComparison.OrdinalIgnoreCase) ||
                              val.Contains(expected, StringComparison.OrdinalIgnoreCase);
                    return ok
                        ? (true, $"Element '{pc.AutomationId}' contains '{expected}'.")
                        : (false, $"Element '{pc.AutomationId}' text '{name}'/'{val}' does not contain '{expected}'.");
                }
                var snap = UiaService.ScanWindowCached(window);
                bool matched = snap.Elements.Any(e =>
                    (string.IsNullOrWhiteSpace(pc.ControlType) || string.Equals(e.ControlType, pc.ControlType, StringComparison.OrdinalIgnoreCase)) &&
                    (e.Name.Contains(expected, StringComparison.OrdinalIgnoreCase) ||
                     e.ValuePreview.Contains(expected, StringComparison.OrdinalIgnoreCase)));
                return matched
                    ? (true, $"Window contains text '{expected}'.")
                    : (false, $"No element contains text '{expected}'.");
            }

            case "toggle_state":
            {
                var el = FindByIdAndType(window, pc.AutomationId, pc.ControlType);
                if (el == null)
                    return (false, $"Element '{pc.AutomationId}' not found for toggle_state.");
                if (!el.TryGetCurrentPattern(TogglePattern.Pattern, out object togObj))
                    return (false, $"Element '{pc.AutomationId}' does not support TogglePattern.");
                string actual = ((TogglePattern)togObj).Current.ToggleState.ToString();
                return string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase)
                    ? (true, $"ToggleState is '{actual}'.")
                    : (false, $"Expected ToggleState '{expected}', actual '{actual}'.");
            }

            case "tree_hash_changed":
            {
                string baseline = !string.IsNullOrWhiteSpace(expected) ? expected : (preHash ?? string.Empty);
                var snap = UiaService.ScanWindowCached(window);
                bool changed = !string.Equals(snap.TreeHash, baseline, StringComparison.Ordinal);
                return changed
                    ? (true, $"TreeHash changed from '{baseline}' to '{snap.TreeHash}'.")
                    : (false, $"TreeHash unchanged ('{snap.TreeHash}').");
            }

            case "window_title_contains":
            {
                string title = window.Current.Name ?? string.Empty;
                return title.Contains(expected, StringComparison.OrdinalIgnoreCase)
                    ? (true, $"Window title '{title}' contains '{expected}'.")
                    : (false, $"Window title '{title}' does not contain '{expected}'.");
            }

            default:
                return (false, $"UNSUPPORTED_POSTCONDITION: Unknown kind '{pc.Kind}'.");
        }
    }

    public static (bool Passed, string Detail) VerifyPostcondition(
        IntPtr hwnd,
        PostconditionDto pc,
        string? preHash = null)
    {
        if (hwnd == IntPtr.Zero || !Win32Native.IsWindow(hwnd))
            return (false, "Target HWND is no longer a valid window.");

        AutomationElement window;
        try
        {
            window = AutomationElement.FromHandle(hwnd);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }

        int timeoutMs = Math.Clamp(pc.TimeoutMs, 50, 15000);
        var sw = Stopwatch.StartNew();
        string lastDetail = "Postcondition not satisfied.";

        while (true)
        {
            try
            {
                if (!Win32Native.IsWindow(hwnd))
                {
                    if (string.Equals(pc.Kind, "element_gone", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(pc.Kind, "tree_hash_changed", StringComparison.OrdinalIgnoreCase))
                        return (true, "Window closed.");
                    return (false, "Window closed before postcondition satisfied.");
                }

                var (passed, detail) = EvaluatePostconditionOnce(window, pc, preHash);
                if (passed)
                    return (true, detail);
                lastDetail = detail;
            }
            catch (Exception ex)
            {
                lastDetail = ex.Message;
            }

            if (sw.ElapsedMilliseconds >= timeoutMs)
                break;
            Thread.Sleep(15);
        }

        return (false, lastDetail);
    }

    public static ReplayStepResult ExecuteReplayStep(ReplayStepRequest req)
    {
        var sw = Stopwatch.StartNew();

        // 1. Check Kill-Switch and PAUSED_FOR_HUMAN
        if (!string.IsNullOrWhiteSpace(req.StateDir))
        {
            if (File.Exists(Path.Combine(req.StateDir, "KILL_SWITCH")))
            {
                return new ReplayStepResult(false, "KILLED_BY_USER", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    "KILL_SWITCH file is active.");
            }
            if (File.Exists(Path.Combine(req.StateDir, "PAUSED_FOR_HUMAN")))
            {
                return new ReplayStepResult(false, "PAUSED_FOR_HUMAN", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    "PAUSED_FOR_HUMAN state is active.");
            }
        }

        // 2. Check HWND + PID
        IntPtr hwnd;
        try
        {
            hwnd = UiaService.ParseHwnd(req.Hwnd);
        }
        catch (Exception ex)
        {
            return new ReplayStepResult(false, "TOCTOU_WINDOW_SWAPPED", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2), ex.Message);
        }

        if (hwnd == IntPtr.Zero || !Win32Native.IsWindow(hwnd))
        {
            return new ReplayStepResult(false, "TOCTOU_WINDOW_SWAPPED", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                "Target HWND is no longer a valid window.");
        }

        Win32Native.GetWindowThreadProcessId(hwnd, out uint actualPid);
        if (req.ExpectedPid > 0 && (int)actualPid != req.ExpectedPid)
        {
            return new ReplayStepResult(false, "TOCTOU_WINDOW_SWAPPED", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"PID mismatch: expected {req.ExpectedPid}, actual {actualPid}.");
        }

        // 3. UIPI integrity check
        int myRid = Win32Native.GetCurrentIntegrityRid();
        int targetRid = Win32Native.GetProcessIntegrityRid((int)actualPid);
        if (myRid >= 0 && targetRid > myRid)
        {
            return new ReplayStepResult(false, "UIPI_DENIED", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Executor integrity {Win32Native.IntegrityRidToName(myRid)} < target {Win32Native.IntegrityRidToName(targetRid)}.");
        }

        // 3b. PiP Isolation Window/PID Fence
        if (!PipSessionService.ValidateWindowAccess(req.StateDir, hwnd, (int)actualPid, out string pipStatus, out string pipDetail))
        {
            return new ReplayStepResult(false, pipStatus, "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2), pipDetail);
        }

        // 4. Optional foreground check
        if (req.RequireForeground)
        {
            IntPtr fg = Win32Native.GetForegroundWindow();
            if (fg != hwnd)
            {
                return new ReplayStepResult(false, "TOCTOU_FOCUS_CHANGED", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    $"Foreground HWND changed to 0x{fg.ToInt64():X8}.");
            }
        }

        AutomationElement window;
        WindowDto winDto;
        try
        {
            window = AutomationElement.FromHandle(hwnd);
            winDto = UiaService.BuildWindowDto(window);
        }
        catch (Exception ex)
        {
            return new ReplayStepResult(false, "TOCTOU_WINDOW_SWAPPED", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2), ex.Message);
        }

        // 5. L3 window hard-block
        if (PolicyGuard.IsL3Window(winDto.ProcessName, winDto.Title, req.StateDir))
        {
            return new ReplayStepResult(false, "DENIED_L3", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                "L3_SENSITIVE_WINDOW blocked by native replay engine.");
        }

        // 6. Fast-path targeted element lookup
        var (target, strategy) = LocateElementFast(window, winDto.Bounds, req.Locator);
        if (target == null)
        {
            return new ReplayStepResult(false, "LOCATOR_NOT_FOUND", "none", false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Element not found for locator (id='{req.Locator.AutomationId}', type='{req.Locator.ControlType}', name='{req.Locator.Name}').");
        }

        var cur = target.Cached;
        string actualType = UiaService.NormalizeControlType(cur.ControlType);
        string actualName = cur.Name ?? string.Empty;
        string actualAutoId = cur.AutomationId ?? string.Empty;
        string actualClass = cur.ClassName ?? string.Empty;
        var actualBounds = UiaService.ToRectDto(cur.BoundingRectangle);

        var matchedEl = new ElementDto(
            "replay",
            actualType,
            actualName,
            actualAutoId,
            actualClass,
            actualBounds,
            cur.IsEnabled,
            new List<string>());

        if (!cur.IsEnabled)
        {
            return new ReplayStepResult(false, "NO_EFFECT", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                "Target control is disabled (IsEnabled=false).", matchedEl);
        }

        // 7. Live Native L0-L3 policy enforcement
        var (policyLevel, policyReason) = PolicyGuard.ClassifyAction(
            winDto.ProcessName,
            winDto.Title,
            actualType,
            actualName,
            actualAutoId,
            string.Empty,
            req.Action,
            req.Value,
            req.StateDir);
        if (policyLevel == "L3")
        {
            return new ReplayStepResult(false, "DENIED_L3", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                policyReason, matchedEl);
        }
        if (policyLevel == "L2" && !req.Approved)
        {
            return new ReplayStepResult(false, "HALTED_L2_CONFIRM_REQUIRED", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                policyReason, matchedEl);
        }

        // 8. Capture pre-hash ONLY when postcondition requires tree_hash_changed
        string? preHash = null;
        if (req.Postcondition != null &&
            string.Equals(req.Postcondition.Kind, "tree_hash_changed", StringComparison.OrdinalIgnoreCase) &&
            string.IsNullOrWhiteSpace(req.Postcondition.Expected))
        {
            preHash = UiaService.ScanWindowCached(window).TreeHash;
        }

        // 9. Execute non-intrusive UIA Pattern (0px cursor movement)
        string act = (req.Action ?? string.Empty).Trim().ToLowerInvariant();
        try
        {
            switch (act)
            {
                case "invoke":
                case "click":
                    if (target.TryGetCurrentPattern(InvokePattern.Pattern, out object invObj))
                        ((InvokePattern)invObj).Invoke();
                    else
                        return new ReplayStepResult(false, "NO_EFFECT", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Control does not support InvokePattern.", matchedEl);
                    break;

                case "set_value":
                    if (target.TryGetCurrentPattern(ValuePattern.Pattern, out object valObj))
                        ((ValuePattern)valObj).SetValue(req.Value ?? string.Empty);
                    else
                        return new ReplayStepResult(false, "NO_EFFECT", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Control does not support ValuePattern.", matchedEl);
                    break;

                case "toggle":
                    if (target.TryGetCurrentPattern(TogglePattern.Pattern, out object togObj))
                        ((TogglePattern)togObj).Toggle();
                    else
                        return new ReplayStepResult(false, "NO_EFFECT", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Control does not support TogglePattern.", matchedEl);
                    break;

                case "select":
                    if (target.TryGetCurrentPattern(SelectionItemPattern.Pattern, out object selObj))
                        ((SelectionItemPattern)selObj).Select();
                    else
                        return new ReplayStepResult(false, "NO_EFFECT", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Control does not support SelectionItemPattern.", matchedEl);
                    break;

                case "expand":
                    if (target.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out object expObj))
                    {
                        var ec = (ExpandCollapsePattern)expObj;
                        if (ec.Current.ExpandCollapseState == ExpandCollapseState.Collapsed) ec.Expand();
                        else ec.Collapse();
                    }
                    else
                        return new ReplayStepResult(false, "NO_EFFECT", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Control does not support ExpandCollapsePattern.", matchedEl);
                    break;

                case "scroll_item":
                    if (target.TryGetCurrentPattern(ScrollItemPattern.Pattern, out object siObj))
                        ((ScrollItemPattern)siObj).ScrollIntoView();
                    else
                        return new ReplayStepResult(false, "NO_EFFECT", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Control does not support ScrollItemPattern.", matchedEl);
                    break;

                case "press_key":
                case "hotkey":
                case "type_text":
                {
                    if (!KeyboardService.EnsureTargetForeground(hwnd, req.RequireForeground, !req.RequireForeground, out string fgStatus, out string fgDetail))
                        return new ReplayStepResult(false, fgStatus, strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            fgDetail, matchedEl);
                    try { target.SetFocus(); } catch { }
                    if (KeyboardService.IsLowIntegritySandboxTarget(hwnd))
                        Win32Native.PostMessageW(hwnd, Win32Native.WM_SETFOCUS, IntPtr.Zero, IntPtr.Zero);
                    Thread.Sleep(10);
                    if (!KeyboardService.SendToFocusedWindow(hwnd, act, req.Value ?? string.Empty, 1, 15, req.StateDir, out string kStatus, out string kDetail))
                        return new ReplayStepResult(false, kStatus, strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            kDetail, matchedEl);
                    break;
                }

                default:
                    return new ReplayStepResult(false, "UNSUPPORTED_ACTION", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                        $"Unsupported action: {req.Action}", matchedEl);
            }
        }
        catch (Exception ex)
        {
            return new ReplayStepResult(false, "NO_EFFECT", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                ex.Message, matchedEl);
        }

        // 10. Deterministic Postcondition verification (immediate return when satisfied)
        if (req.Postcondition != null)
        {
            var (passed, detail) = VerifyPostcondition(hwnd, req.Postcondition, preHash);
            if (!passed)
            {
                return new ReplayStepResult(false, "POSTCONDITION_FAILED", strategy, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    detail, matchedEl);
            }
            return new ReplayStepResult(true, "OK", strategy, true, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                detail, matchedEl);
        }

        return new ReplayStepResult(true, "OK", strategy, true, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
            null, matchedEl);
    }
}
