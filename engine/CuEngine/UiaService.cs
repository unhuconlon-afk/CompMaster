using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Automation;

namespace CuEngine;

internal static class UiaService
{
    private static readonly HashSet<string> NoiseContainers = new(StringComparer.OrdinalIgnoreCase)
    {
        "Pane", "Group", "Custom", "ScrollBar", "Thumb", "Separator", "Image", "List", "Table", "DataItem"
    };

    private static readonly HashSet<string> InteractivePatterns = new(StringComparer.OrdinalIgnoreCase)
    {
        "invoke", "value", "toggle", "select", "expand"
    };

    private static readonly HashSet<string> BrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "opera.exe",
        "chrome", "msedge", "brave", "firefox", "opera"
    };

    internal static bool IsBrowserProcess(string? processName) =>
        !string.IsNullOrWhiteSpace(processName) && BrowserProcessNames.Contains(processName.Trim());

    internal static bool HasInteractivePattern(IReadOnlyCollection<string> patterns)
    {
        foreach (string p in patterns)
        {
            if (InteractivePatterns.Contains(p))
                return true;
        }
        return false;
    }

    private static bool IsPrunableElement(string role, string name, List<string> patterns, string valPreview)
    {
        if (string.Equals(role, "Text", StringComparison.OrdinalIgnoreCase))
            return string.IsNullOrWhiteSpace(name);
        if (NoiseContainers.Contains(role))
            return string.IsNullOrWhiteSpace(name) && !HasInteractivePattern(patterns) && string.IsNullOrWhiteSpace(valPreview);
        return false;
    }

    private static bool BoundsNearEqual(RectDto a, RectDto b, double tol = 2.5)
    {
        return Math.Abs(a.X - b.X) <= tol &&
               Math.Abs(a.Y - b.Y) <= tol &&
               Math.Abs(a.W - b.W) <= tol &&
               Math.Abs(a.H - b.H) <= tol;
    }

    private static (AutomationElement Root, string Url) ResolveBrowserContentRoot(AutomationElement window)
    {
        try
        {
            var docs = window.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Document));
            AutomationElement? best = null;
            double bestArea = -1.0;
            bool bestIsRootWebArea = false;

            for (int i = 0; i < docs.Count; i++)
            {
                try
                {
                    var d = docs[i];
                    var c = d.Current;
                    if (c.IsOffscreen) continue;
                    var r = ToRectDto(c.BoundingRectangle);
                    if (r.W <= 0 || r.H <= 0) continue;
                    bool isRootWeb = string.Equals(c.AutomationId, "RootWebArea", StringComparison.OrdinalIgnoreCase);
                    double area = r.W * r.H;
                    if (best == null || (isRootWeb && !bestIsRootWebArea) || (isRootWeb == bestIsRootWebArea && area > bestArea))
                    {
                        best = d;
                        bestArea = area;
                        bestIsRootWebArea = isRootWeb;
                    }
                }
                catch { }
            }

            if (best != null)
            {
                string url = string.Empty;
                try
                {
                    if (best.TryGetCurrentPattern(ValuePattern.Pattern, out object? vpObj) && vpObj is ValuePattern vp)
                        url = vp.Current.Value ?? string.Empty;
                }
                catch { }
                return (best, url);
            }
        }
        catch { }
        return (window, string.Empty);
    }

    internal static string NormalizeControlType(ControlType? ct)
    {
        if (ct == null) return "Unknown";
        string name = ct.ProgrammaticName ?? "Unknown";
        return name.StartsWith("ControlType.", StringComparison.Ordinal)
            ? name["ControlType.".Length..]
            : name;
    }

    internal static RectDto ToRectDto(Rect r)
    {
        if (r.IsEmpty || double.IsInfinity(r.Width) || double.IsInfinity(r.Height))
            return new RectDto(0, 0, 0, 0);
        return new RectDto(Math.Round(r.X, 1), Math.Round(r.Y, 1), Math.Round(r.Width, 1), Math.Round(r.Height, 1));
    }

    [ThreadStatic]
    private static CacheRequest? t_scanCacheRequest;
    [ThreadStatic]
    private static CacheRequest? t_windowCacheRequest;
    [ThreadStatic]
    private static CacheRequest? t_targetCacheRequest;

    private static CacheRequest GetScanCacheRequest() => t_scanCacheRequest ??= BuildScanCacheRequest();
    private static CacheRequest GetWindowCacheRequest() => t_windowCacheRequest ??= BuildWindowCacheRequest();
    internal static CacheRequest GetTargetCacheRequest() => t_targetCacheRequest ??= BuildTargetCacheRequest();

    private static CacheRequest BuildScanCacheRequest()
    {
        var req = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            AutomationElementMode = AutomationElementMode.None
        };
        req.Add(AutomationElement.NameProperty);
        req.Add(AutomationElement.AutomationIdProperty);
        req.Add(AutomationElement.ControlTypeProperty);
        req.Add(AutomationElement.BoundingRectangleProperty);
        req.Add(AutomationElement.IsOffscreenProperty);
        req.Add(AutomationElement.IsEnabledProperty);
        req.Add(AutomationElement.ClassNameProperty);
        req.Add(AutomationElement.IsInvokePatternAvailableProperty);
        req.Add(AutomationElement.IsValuePatternAvailableProperty);
        req.Add(AutomationElement.IsTogglePatternAvailableProperty);
        req.Add(AutomationElement.IsSelectionItemPatternAvailableProperty);
        req.Add(AutomationElement.IsExpandCollapsePatternAvailableProperty);
        req.Add(AutomationElement.IsScrollPatternAvailableProperty);
        req.Add(AutomationElement.IsScrollItemPatternAvailableProperty);
        req.Add(ValuePattern.ValueProperty);
        req.Add(TogglePattern.ToggleStateProperty);
        return req;
    }

    private static CacheRequest BuildWindowCacheRequest()
    {
        var req = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            AutomationElementMode = AutomationElementMode.None
        };
        req.Add(AutomationElement.NativeWindowHandleProperty);
        req.Add(AutomationElement.ProcessIdProperty);
        req.Add(AutomationElement.NameProperty);
        req.Add(AutomationElement.BoundingRectangleProperty);
        return req;
    }

    private static CacheRequest BuildTargetCacheRequest()
    {
        var req = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            AutomationElementMode = AutomationElementMode.Full
        };
        req.Add(AutomationElement.ControlTypeProperty);
        req.Add(AutomationElement.AutomationIdProperty);
        req.Add(AutomationElement.NameProperty);
        req.Add(AutomationElement.BoundingRectangleProperty);
        req.Add(AutomationElement.IsEnabledProperty);
        return req;
    }

    public static List<WindowDto> ListTopWindows(bool includeShell = false)
    {
        var result = new List<WindowDto>();
        var seenHwnds = new HashSet<long>();
        var root = AutomationElement.RootElement;
        var cache = new CacheRequest { TreeScope = TreeScope.Element | TreeScope.Children };
        cache.Add(AutomationElement.NameProperty);
        cache.Add(AutomationElement.ProcessIdProperty);
        cache.Add(AutomationElement.NativeWindowHandleProperty);
        cache.Add(AutomationElement.BoundingRectangleProperty);
        cache.Add(AutomationElement.IsOffscreenProperty);

        using (cache.Activate())
        {
            var children = root.FindAll(TreeScope.Children, System.Windows.Automation.Condition.TrueCondition);
            for (int i = 0; i < children.Count; i++)
            {
                try
                {
                    var c = children[i].Cached;
                    if (c.IsOffscreen) continue;
                    int hwndInt = c.NativeWindowHandle;
                    if (hwndInt == 0) continue;
                    var bounds = ToRectDto(c.BoundingRectangle);
                    if (bounds.W <= 0 || bounds.H <= 0) continue;

                    int pid = c.ProcessId;
                    uint dpi = Win32Native.GetDpiForWindow(new IntPtr(hwndInt));
                    if (dpi == 0) dpi = Win32Native.GetDpiForSystem();
                    int rid = Win32Native.GetProcessIntegrityRid(pid);

                    seenHwnds.Add(hwndInt);
                    result.Add(new WindowDto(
                        $"0x{hwndInt:X8}",
                        pid,
                        Win32Native.SafeGetProcessName(pid),
                        c.Name ?? string.Empty,
                        dpi,
                        Win32Native.IntegrityRidToName(rid),
                        bounds
                    ));
                }
                catch
                {
                    // Skip transient windows during enumeration.
                }
            }
        }
        if (result.Count == 0 || includeShell)
        {
            Win32Native.EnumWindows((h, _) =>
            {
                try
                {
                    if (seenHwnds.Contains(h.ToInt64())) return true;
                    if (!Win32Native.IsWindowVisible(h)) return true;
                    if (!Win32Native.GetWindowRect(h, out var r)) return true;
                    double w = r.Right - r.Left;
                    double hh = r.Bottom - r.Top;
                    if (w <= 0 || hh <= 0) return true;
                    Win32Native.GetWindowThreadProcessId(h, out uint pidU);
                    int pid = (int)pidU;
                    if (pid <= 0) return true;
                    uint dpi = Win32Native.GetDpiForWindow(h);
                    if (dpi == 0) dpi = Win32Native.GetDpiForSystem();
                    int rid = Win32Native.GetProcessIntegrityRid(pid);
                    seenHwnds.Add(h.ToInt64());
                    result.Add(new WindowDto(
                        $"0x{h.ToInt64():X8}",
                        pid,
                        Win32Native.SafeGetProcessName(pid),
                        Win32Native.SafeGetWindowText(h),
                        dpi,
                        Win32Native.IntegrityRidToName(rid),
                        new RectDto(r.Left, r.Top, w, hh)
                    ));
                }
                catch { }
                return true;
            }, IntPtr.Zero);
        }
        return result;
    }

    public static IntPtr ParseHwnd(string hwndStr)
    {
        string s = hwndStr.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return new IntPtr(long.Parse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture));
        return new IntPtr(long.Parse(s, CultureInfo.InvariantCulture));
    }

    public static AutomationElement? ResolveWindow(string? hwndHex, string? appFilter)
    {
        if (!string.IsNullOrWhiteSpace(hwndHex))
        {
            IntPtr h = ParseHwnd(hwndHex);
            if (Win32Native.IsWindow(h))
                return AutomationElement.FromHandle(h);
            return null;
        }

        if (!string.IsNullOrWhiteSpace(appFilter))
        {
            var windows = ListTopWindows();
            var match = windows.FirstOrDefault(w =>
                w.ProcessName.Contains(appFilter, StringComparison.OrdinalIgnoreCase) ||
                w.Title.Contains(appFilter, StringComparison.OrdinalIgnoreCase));
            if (match != null)
                return AutomationElement.FromHandle(ParseHwnd(match.Hwnd));
        }

        IntPtr fg = Win32Native.GetForegroundWindow();
        if (fg != IntPtr.Zero && Win32Native.IsWindow(fg))
            return AutomationElement.FromHandle(fg);

        return null;
    }

    internal static WindowDto BuildWindowDto(AutomationElement window)
    {
        var updated = window.GetUpdatedCache(GetWindowCacheRequest());
        var c = updated.Cached;
        IntPtr hwnd = new IntPtr(c.NativeWindowHandle);
        int pid = c.ProcessId;
        uint dpi = hwnd != IntPtr.Zero ? Win32Native.GetDpiForWindow(hwnd) : Win32Native.GetDpiForSystem();
        if (dpi == 0) dpi = Win32Native.GetDpiForSystem();
        int rid = Win32Native.GetProcessIntegrityRid(pid);
        return new WindowDto(
            $"0x{c.NativeWindowHandle:X8}",
            pid,
            Win32Native.SafeGetProcessName(pid),
            c.Name ?? string.Empty,
            dpi,
            Win32Native.IntegrityRidToName(rid),
            ToRectDto(c.BoundingRectangle)
        );
    }

    private static double ComputeMaxEmptyContainerRatio(
        RectDto winBounds,
        List<RectDto> containers,
        List<ElementDto> elements)
    {
        double winArea = Math.Max(1.0, winBounds.W * winBounds.H);
        double maxRatio = 0.0;
        double titleCutoffY = winBounds.Y + 32.0;

        foreach (var c in containers)
        {
            bool hasInteractiveChild = false;
            foreach (var e in elements)
            {
                if (e.Patterns.Count == 0 || e.Bounds.Y < titleCutoffY)
                    continue;
                double cx = e.Bounds.X + e.Bounds.W * 0.5;
                double cy = e.Bounds.Y + e.Bounds.H * 0.5;
                if (cx >= c.X && cx <= c.X + c.W && cy >= c.Y && cy <= c.Y + c.H)
                {
                    hasInteractiveChild = true;
                    break;
                }
            }
            if (!hasInteractiveChild)
            {
                double ratio = Math.Clamp((c.W * c.H) / winArea, 0.0, 1.0);
                if (ratio > maxRatio)
                    maxRatio = ratio;
            }
        }
        return Math.Round(maxRatio, 3);
    }

    public static SnapshotDto ScanWindowCached(AutomationElement window, int maxElements = 250, string scope = "content")
    {
        var sw = Stopwatch.StartNew();
        WindowDto winDto = BuildWindowDto(window);
        AutomationElement scanRoot = window;
        if (IsBrowserProcess(winDto.ProcessName) && !string.Equals(scope, "window", StringComparison.OrdinalIgnoreCase))
        {
            var (contentRoot, docUrl) = ResolveBrowserContentRoot(window);
            scanRoot = contentRoot;
            if (!string.IsNullOrWhiteSpace(docUrl))
                winDto = winDto with { Url = docUrl };
        }

        var elements = new List<ElementDto>();
        var containers = new List<RectDto>();
        int rawCount = 0;

        using (GetScanCacheRequest().Activate())
        {
            var all = scanRoot.FindAll(TreeScope.Descendants, System.Windows.Automation.Condition.TrueCondition);
            rawCount = all.Count;
            int idx = 1;
            for (int i = 0; i < all.Count; i++)
            {
                try
                {
                    var el = all[i];
                    var c = el.Cached;
                    if (c.IsOffscreen) continue;

                    var bounds = ToRectDto(c.BoundingRectangle);
                    if (bounds.W <= 0 || bounds.H <= 0) continue;

                    string role = NormalizeControlType(c.ControlType);
                    string name = c.Name ?? string.Empty;
                    string autoId = c.AutomationId ?? string.Empty;
                    string className = c.ClassName ?? string.Empty;

                    if (role is "Pane" or "Custom" or "Document" && bounds.W >= 80 && bounds.H >= 80)
                    {
                        containers.Add(bounds);
                    }

                    var patterns = new List<string>();
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsInvokePatternAvailableProperty), true))
                        patterns.Add("invoke");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsValuePatternAvailableProperty), true))
                        patterns.Add("value");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsTogglePatternAvailableProperty), true))
                        patterns.Add("toggle");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsSelectionItemPatternAvailableProperty), true))
                        patterns.Add("select");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsExpandCollapsePatternAvailableProperty), true))
                        patterns.Add("expand");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsScrollPatternAvailableProperty), true))
                        patterns.Add("scroll");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsScrollItemPatternAvailableProperty), true))
                        patterns.Add("scroll_item");

                    string valPreview = string.Empty;
                    if (patterns.Contains("value"))
                    {
                        try
                        {
                            if (el.GetCachedPropertyValue(ValuePattern.ValueProperty) is string s && !string.IsNullOrEmpty(s))
                                valPreview = s.Length > 48 ? s[..48] + "..." : s;
                        }
                        catch { }
                    }

                    if (IsPrunableElement(role, name, patterns, valPreview))
                    {
                        continue;
                    }

                    string toggleState = string.Empty;
                    if (patterns.Contains("toggle"))
                    {
                        try
                        {
                            if (el.GetCachedPropertyValue(TogglePattern.ToggleStateProperty) is ToggleState ts)
                                toggleState = ts.ToString();
                        }
                        catch { }
                    }

                    if (elements.Count > 0 && !string.IsNullOrWhiteSpace(name))
                    {
                        var prev = elements[^1];
                        if (string.Equals(prev.Name, name, StringComparison.Ordinal) && BoundsNearEqual(prev.Bounds, bounds))
                        {
                            bool prevInteractive = HasInteractivePattern(prev.Patterns);
                            bool curInteractive = HasInteractivePattern(patterns);
                            if (!prevInteractive && curInteractive)
                            {
                                elements[^1] = new ElementDto(
                                    prev.RefId,
                                    role,
                                    name,
                                    autoId,
                                    className,
                                    bounds,
                                    c.IsEnabled,
                                    patterns,
                                    valPreview,
                                    0,
                                    toggleState
                                );
                                continue;
                            }
                            if (prevInteractive && !curInteractive)
                            {
                                continue;
                            }
                        }
                    }

                    if (elements.Count < maxElements)
                    {
                        elements.Add(new ElementDto(
                            $"e{idx++}",
                            role,
                            name,
                            autoId,
                            className,
                            bounds,
                            c.IsEnabled,
                            patterns,
                            valPreview,
                            0,
                            toggleState
                        ));
                    }
                }
                catch
                {
                    // Element became unavailable mid-scan.
                }
            }
        }

        sw.Stop();
        string hash = ComputeTreeHash(winDto, elements);
        double maxEmptyRatio = ComputeMaxEmptyContainerRatio(winDto.Bounds, containers, elements);
        return new SnapshotDto(winDto, rawCount, elements.Count, Math.Round(sw.Elapsed.TotalMilliseconds, 2), true, hash, elements, null, maxEmptyRatio);
    }

    public static SnapshotDto ScanWindowUncached(AutomationElement window, int maxElements = 250)
    {
        var sw = Stopwatch.StartNew();
        WindowDto winDto = BuildWindowDto(window);
        var elements = new List<ElementDto>();
        var containers = new List<RectDto>();
        int rawCount = 0;
        int idx = 1;

        var walker = TreeWalker.ControlViewWalker;
        void Walk(AutomationElement node, int depth)
        {
            if (depth > 16) return;
            AutomationElement? child;
            try { child = walker.GetFirstChild(node); }
            catch { return; }

            while (child != null)
            {
                rawCount++;
                try
                {
                    var c = child.Current;
                    var bounds = ToRectDto(c.BoundingRectangle);
                    string role = NormalizeControlType(c.ControlType);
                    string name = c.Name ?? string.Empty;
                    string autoId = c.AutomationId ?? string.Empty;
                    string className = c.ClassName ?? string.Empty;

                    if (role is "Pane" or "Custom" or "Document" && bounds.W >= 80 && bounds.H >= 80)
                    {
                        containers.Add(bounds);
                    }

                    if (!c.IsOffscreen && bounds.W > 0 && bounds.H > 0)
                    {
                        var patterns = new List<string>();
                        foreach (var p in child.GetSupportedPatterns())
                        {
                            if (p == InvokePattern.Pattern) patterns.Add("invoke");
                            else if (p == ValuePattern.Pattern) patterns.Add("value");
                            else if (p == TogglePattern.Pattern) patterns.Add("toggle");
                            else if (p == SelectionItemPattern.Pattern) patterns.Add("select");
                            else if (p == ExpandCollapsePattern.Pattern) patterns.Add("expand");
                            else if (p == ScrollPattern.Pattern) patterns.Add("scroll");
                            else if (p == ScrollItemPattern.Pattern) patterns.Add("scroll_item");
                        }

                        if (!IsPrunableElement(role, name, patterns, ""))
                        {
                            if (elements.Count < maxElements)
                            {
                                elements.Add(new ElementDto(
                                    $"e{idx++}",
                                    role,
                                    name,
                                    autoId,
                                    className,
                                    bounds,
                                    c.IsEnabled,
                                    patterns,
                                    "",
                                    depth
                                ));
                            }
                        }
                    }
                    Walk(child, depth + 1);
                }
                catch { }

                try { child = walker.GetNextSibling(child); }
                catch { break; }
            }
        }

        Walk(window, 0);
        sw.Stop();
        string hash = ComputeTreeHash(winDto, elements);
        double maxEmptyRatio = ComputeMaxEmptyContainerRatio(winDto.Bounds, containers, elements);
        return new SnapshotDto(winDto, rawCount, elements.Count, Math.Round(sw.Elapsed.TotalMilliseconds, 2), false, hash, elements, null, maxEmptyRatio);
    }

    public static string ComputeTreeHash(WindowDto win, List<ElementDto> elements)
    {
        var sb = new StringBuilder();
        sb.Append(win.Hwnd).Append('|').Append(win.Title).Append('\n');
        foreach (var e in elements)
        {
            sb.Append(e.ControlType).Append('|')
              .Append(e.AutomationId).Append('|')
              .Append(e.Name).Append('|')
              .Append(e.IsEnabled).Append('|')
              .Append(e.ValuePreview).Append('|')
              .Append(e.ToggleState).Append('|')
              .Append(e.Bounds.X).Append(',').Append(e.Bounds.Y).Append('\n');
        }
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(digest).ToLowerInvariant()[..16];
    }

    internal static ControlType? TryParseControlType(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        return name.Trim().ToLowerInvariant() switch
        {
            "button" => ControlType.Button,
            "calendar" => ControlType.Calendar,
            "checkbox" => ControlType.CheckBox,
            "combobox" => ControlType.ComboBox,
            "custom" => ControlType.Custom,
            "datagrid" => ControlType.DataGrid,
            "dataitem" => ControlType.DataItem,
            "document" => ControlType.Document,
            "edit" => ControlType.Edit,
            "group" => ControlType.Group,
            "header" => ControlType.Header,
            "headeritem" => ControlType.HeaderItem,
            "hyperlink" => ControlType.Hyperlink,
            "image" => ControlType.Image,
            "list" => ControlType.List,
            "listitem" => ControlType.ListItem,
            "menu" => ControlType.Menu,
            "menubar" => ControlType.MenuBar,
            "menuitem" => ControlType.MenuItem,
            "pane" => ControlType.Pane,
            "progressbar" => ControlType.ProgressBar,
            "radiobutton" => ControlType.RadioButton,
            "scrollbar" => ControlType.ScrollBar,
            "separator" => ControlType.Separator,
            "slider" => ControlType.Slider,
            "spinner" => ControlType.Spinner,
            "splitbutton" => ControlType.SplitButton,
            "statusbar" => ControlType.StatusBar,
            "tab" => ControlType.Tab,
            "tabitem" => ControlType.TabItem,
            "table" => ControlType.Table,
            "text" => ControlType.Text,
            "thumb" => ControlType.Thumb,
            "titlebar" => ControlType.TitleBar,
            "toolbar" => ControlType.ToolBar,
            "tooltip" => ControlType.ToolTip,
            "tree" => ControlType.Tree,
            "treeitem" => ControlType.TreeItem,
            "window" => ControlType.Window,
            _ => null
        };
    }

    private static AutomationElement? FindTargetElement(AutomationElement window, ActionRequest req)
    {
        using (GetTargetCacheRequest().Activate())
        {
            var expectedCt = TryParseControlType(req.ExpectedControlType);

            if (!string.IsNullOrWhiteSpace(req.ExpectedAutomationId))
            {
                System.Windows.Automation.Condition cond = new PropertyCondition(AutomationElement.AutomationIdProperty, req.ExpectedAutomationId);
                if (expectedCt != null)
                {
                    cond = new AndCondition(cond, new PropertyCondition(AutomationElement.ControlTypeProperty, expectedCt));
                }
                var byId = window.FindFirst(TreeScope.Descendants, cond);
                if (byId != null) return byId;
            }

            System.Windows.Automation.Condition searchCond = System.Windows.Automation.Condition.TrueCondition;
            if (!string.IsNullOrWhiteSpace(req.ExpectedName) && expectedCt != null)
            {
                searchCond = new AndCondition(
                    new PropertyCondition(AutomationElement.NameProperty, req.ExpectedName),
                    new PropertyCondition(AutomationElement.ControlTypeProperty, expectedCt));
            }
            else if (!string.IsNullOrWhiteSpace(req.ExpectedName))
            {
                searchCond = new PropertyCondition(AutomationElement.NameProperty, req.ExpectedName);
            }
            else if (expectedCt != null)
            {
                searchCond = new PropertyCondition(AutomationElement.ControlTypeProperty, expectedCt);
            }

            var all = window.FindAll(TreeScope.Descendants, searchCond);
            for (int i = 0; i < all.Count; i++)
            {
                try
                {
                    var el = all[i];
                    var c = el.Cached;
                    string role = NormalizeControlType(c.ControlType);
                    if (!string.Equals(role, req.ExpectedControlType, StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (!string.IsNullOrEmpty(req.ExpectedName) &&
                        !string.Equals(c.Name ?? string.Empty, req.ExpectedName, StringComparison.Ordinal))
                        continue;

                    var b = ToRectDto(c.BoundingRectangle);
                    if (Math.Abs(b.X - req.ExpectedBounds.X) <= 30 && Math.Abs(b.Y - req.ExpectedBounds.Y) <= 30)
                        return el;
                }
                catch { }
            }
        }
        return null;
    }

    public static ActionResult ExecuteAtomic(ActionRequest req)
    {
        var sw = Stopwatch.StartNew();

        // 1. Check Kill-Switch and PAUSED_FOR_HUMAN state files
        if (!string.IsNullOrWhiteSpace(req.StateDir))
        {
            string killPath = Path.Combine(req.StateDir, "KILL_SWITCH");
            if (File.Exists(killPath))
            {
                return new ActionResult(false, "KILLED_BY_USER", "", "", sw.Elapsed.TotalMilliseconds, "KILL_SWITCH file is active.");
            }
            string pausedPath = Path.Combine(req.StateDir, "PAUSED_FOR_HUMAN");
            if (File.Exists(pausedPath))
            {
                return new ActionResult(false, "PAUSED_FOR_HUMAN", "", "", sw.Elapsed.TotalMilliseconds, "PAUSED_FOR_HUMAN state is active.");
            }
        }

        // 2. Check HWND + PID
        IntPtr hwnd = ParseHwnd(req.Hwnd);
        if (hwnd == IntPtr.Zero || !Win32Native.IsWindow(hwnd))
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", sw.Elapsed.TotalMilliseconds, "Target HWND is no longer a valid window.");

        Win32Native.GetWindowThreadProcessId(hwnd, out uint actualPid);
        if ((int)actualPid != req.ExpectedPid)
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", sw.Elapsed.TotalMilliseconds, $"PID mismatch: expected {req.ExpectedPid}, actual {actualPid}.");

        // 3. UIPI integrity check
        int myRid = Win32Native.GetCurrentIntegrityRid();
        int targetRid = Win32Native.GetProcessIntegrityRid((int)actualPid);
        if (myRid >= 0 && targetRid > myRid)
        {
            return new ActionResult(false, "UIPI_DENIED", "", "", sw.Elapsed.TotalMilliseconds,
                $"Executor integrity {Win32Native.IntegrityRidToName(myRid)} < target {Win32Native.IntegrityRidToName(targetRid)}.");
        }

        // 3b. PiP Isolation Window/PID Fence
        if (!PipSessionService.ValidateWindowAccess(req.StateDir, hwnd, (int)actualPid, out string pipStatus, out string pipDetail))
        {
            return new ActionResult(false, pipStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), pipDetail);
        }

        // 4. Optional foreground lock check
        if (req.RequireForeground)
        {
            IntPtr fg = Win32Native.GetForegroundWindow();
            if (fg != hwnd)
                return new ActionResult(false, "TOCTOU_FOCUS_CHANGED", "", "", sw.Elapsed.TotalMilliseconds, $"Foreground HWND changed to 0x{fg.ToInt64():X8}.");
        }

        AutomationElement window;
        try
        {
            window = AutomationElement.FromHandle(hwnd);
        }
        catch (Exception ex)
        {
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", sw.Elapsed.TotalMilliseconds, ex.Message);
        }

        string winProcName = Win32Native.SafeGetProcessName((int)actualPid);
        string winTitle = string.Empty;
        try { winTitle = window.Current.Name ?? string.Empty; } catch { }
        if (PolicyGuard.IsL3Window(winProcName, winTitle, req.StateDir))
        {
            return new ActionResult(false, "DENIED_L3", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                "L3_SENSITIVE_WINDOW blocked by native engine.");
        }

        // 5. Atomic target element re-validation BEFORE full-tree pre-scan (skips wasted scans on drift/disabled)
        var target = FindTargetElement(window, req);
        if (target == null)
            return new ActionResult(false, "TOCTOU_ELEMENT_DRIFTED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Target element disappeared before commit.");

        var cur = target.Cached;
        string actualType = NormalizeControlType(cur.ControlType);
        string actualAutoId = cur.AutomationId ?? string.Empty;
        var actualBounds = ToRectDto(cur.BoundingRectangle);

        if (!string.Equals(actualType, req.ExpectedControlType, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(actualAutoId, req.ExpectedAutomationId, StringComparison.Ordinal))
        {
            return new ActionResult(false, "TOCTOU_ELEMENT_DRIFTED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Element identity mutated: {actualType}/{actualAutoId}");
        }

        double maxDelta = Math.Max(
            Math.Max(Math.Abs(actualBounds.X - req.ExpectedBounds.X), Math.Abs(actualBounds.Y - req.ExpectedBounds.Y)),
            Math.Max(Math.Abs(actualBounds.W - req.ExpectedBounds.W), Math.Abs(actualBounds.H - req.ExpectedBounds.H)));
        if (maxDelta > 5.0)
        {
            return new ActionResult(false, "TOCTOU_ELEMENT_DRIFTED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Element bounding box shifted by {maxDelta:F1}px (> 5.0px threshold).");
        }

        if (!cur.IsEnabled)
        {
            return new ActionResult(false, "NO_EFFECT", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Target control is disabled (IsEnabled=false).");
        }

        // 5b. Native L0-L3 policy enforcement on live element identity
        var (policyLevel, policyReason) = PolicyGuard.ClassifyAction(
            winProcName,
            winTitle,
            actualType,
            cur.Name ?? string.Empty,
            actualAutoId,
            string.Empty,
            req.Action,
            req.Value,
            req.StateDir);
        if (policyLevel == "L3")
        {
            return new ActionResult(false, "DENIED_L3", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), policyReason);
        }
        if (policyLevel == "L2" && !req.Approved)
        {
            return new ActionResult(false, "HALTED_L2_CONFIRM_REQUIRED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), policyReason);
        }

        var preSnap = ScanWindowCached(window);
        string preHash = preSnap.TreeHash;

        // 6. Execute non-intrusive UIA Pattern (0 mouse movement)
        string act = req.Action.Trim().ToLowerInvariant();
        try
        {
            switch (act)
            {
                case "invoke":
                    if (target.TryGetCurrentPattern(InvokePattern.Pattern, out object invObj))
                        ((InvokePattern)invObj).Invoke();
                    else
                        return new ActionResult(false, "NO_EFFECT", preHash, preHash, sw.Elapsed.TotalMilliseconds, "Control does not support InvokePattern.");
                    break;

                case "set_value":
                    if (target.TryGetCurrentPattern(ValuePattern.Pattern, out object valObj))
                        ((ValuePattern)valObj).SetValue(req.Value ?? string.Empty);
                    else
                        return new ActionResult(false, "NO_EFFECT", preHash, preHash, sw.Elapsed.TotalMilliseconds, "Control does not support ValuePattern.");
                    break;

                case "toggle":
                    if (target.TryGetCurrentPattern(TogglePattern.Pattern, out object togObj))
                        ((TogglePattern)togObj).Toggle();
                    else
                        return new ActionResult(false, "NO_EFFECT", preHash, preHash, sw.Elapsed.TotalMilliseconds, "Control does not support TogglePattern.");
                    break;

                case "select":
                    if (target.TryGetCurrentPattern(SelectionItemPattern.Pattern, out object selObj))
                        ((SelectionItemPattern)selObj).Select();
                    else
                        return new ActionResult(false, "NO_EFFECT", preHash, preHash, sw.Elapsed.TotalMilliseconds, "Control does not support SelectionItemPattern.");
                    break;

                case "expand":
                    if (target.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out object expObj))
                    {
                        var ec = (ExpandCollapsePattern)expObj;
                        if (ec.Current.ExpandCollapseState == ExpandCollapseState.Collapsed) ec.Expand();
                        else ec.Collapse();
                    }
                    else
                        return new ActionResult(false, "NO_EFFECT", preHash, preHash, sw.Elapsed.TotalMilliseconds, "Control does not support ExpandCollapsePattern.");
                    break;

                case "scroll_item":
                    if (target.TryGetCurrentPattern(ScrollItemPattern.Pattern, out object siObj))
                        ((ScrollItemPattern)siObj).ScrollIntoView();
                    else
                        return new ActionResult(false, "NO_EFFECT", preHash, preHash, sw.Elapsed.TotalMilliseconds, "Control does not support ScrollItemPattern.");
                    break;

                case "click":
                    if (target.TryGetCurrentPattern(InvokePattern.Pattern, out object clickInvObj))
                    {
                        ((InvokePattern)clickInvObj).Invoke();
                    }
                    else
                    {
                        var cr = ToRectDto(cur.BoundingRectangle);
                        if (cr.W <= 0 || cr.H <= 0)
                            return new ActionResult(false, "NO_EFFECT", preHash, preHash, sw.Elapsed.TotalMilliseconds, "Control has empty bounds for click fallback.");
                        if (!KeyboardService.EnsureTargetForeground(hwnd, req.RequireForeground, !req.RequireForeground, out string cfgS, out string cfgD))
                            return new ActionResult(false, cfgS, preHash, preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), cfgD);
                        int cx = (int)Math.Round(cr.X + cr.W * 0.5);
                        int cy = (int)Math.Round(cr.Y + cr.H * 0.5);
                        if (!MouseService.DispatchMouseAtPoint(hwnd, "click", cx, cy, 0, 0, 0, false, 0, req.StateDir, out string mS, out string mD))
                            return new ActionResult(false, mS, preHash, preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), mD);
                    }
                    break;

                case "right_click":
                case "double_click":
                case "hover":
                {
                    var mr = ToRectDto(cur.BoundingRectangle);
                    if (mr.W <= 0 || mr.H <= 0)
                        return new ActionResult(false, "NO_EFFECT", preHash, preHash, sw.Elapsed.TotalMilliseconds, $"Control has empty bounds for {act}.");
                    if (!KeyboardService.EnsureTargetForeground(hwnd, req.RequireForeground, !req.RequireForeground, out string mfgS, out string mfgD))
                        return new ActionResult(false, mfgS, preHash, preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), mfgD);
                    int mx = (int)Math.Round(mr.X + mr.W * 0.5);
                    int my = (int)Math.Round(mr.Y + mr.H * 0.5);
                    if (!MouseService.DispatchMouseAtPoint(hwnd, act, mx, my, 0, 0, 0, false, 0, req.StateDir, out string mStat, out string mDet))
                        return new ActionResult(false, mStat, preHash, preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), mDet);
                    break;
                }

                case "press_key":
                case "hotkey":
                case "type_text":
                {
                    if (!KeyboardService.EnsureTargetForeground(hwnd, req.RequireForeground, !req.RequireForeground, out string fgStatus, out string fgDetail))
                        return new ActionResult(false, fgStatus, preHash, preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), fgDetail);
                    try { target.SetFocus(); } catch { }
                    if (KeyboardService.IsLowIntegritySandboxTarget(hwnd))
                        Win32Native.PostMessageW(hwnd, Win32Native.WM_SETFOCUS, IntPtr.Zero, IntPtr.Zero);
                    Thread.Sleep(10);
                    if (!KeyboardService.SendToFocusedWindow(hwnd, act, req.Value ?? string.Empty, 1, 15, req.StateDir, out string kStatus, out string kDetail))
                        return new ActionResult(false, kStatus, preHash, preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), kDetail);
                    break;
                }

                default:
                    return new ActionResult(false, "UNSUPPORTED_ACTION", preHash, preHash, sw.Elapsed.TotalMilliseconds, $"Unsupported action: {req.Action}");
            }
        }
        catch (Exception ex)
        {
            return new ActionResult(false, "NO_EFFECT", preHash, preHash, sw.Elapsed.TotalMilliseconds, ex.Message);
        }

        // 7. Action-Induced Diff Check (poll up to 500ms first, then up to settleTimeoutMs)
        SnapshotDto postSnap = preSnap;
        string postHash = preHash;
        int initialWindowMs = Math.Min(500, Math.Max(150, req.SettleTimeoutMs));
        int maxWaitMs = Math.Max(initialWindowMs, req.SettleTimeoutMs);
        var waitSw = Stopwatch.StartNew();
        int[] pollDelays = { 15, 25, 40, 60, 75 };
        int pollIdx = 0;

        while (waitSw.ElapsedMilliseconds < maxWaitMs)
        {
            int delay = pollDelays[Math.Min(pollIdx, pollDelays.Length - 1)];
            pollIdx++;
            Thread.Sleep(delay);
            try
            {
                if (!Win32Native.IsWindow(hwnd))
                    return new ActionResult(true, "CHANGED", preHash, "WINDOW_CLOSED", Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Window closed after action.");

                postSnap = ScanWindowCached(window);
                postHash = postSnap.TreeHash;
                if (postHash != preHash)
                {
                    // Check if a modal dialog popped up as a child window.
                    var modalCond = new AndCondition(
                        new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window),
                        new PropertyCondition(WindowPattern.IsModalProperty, true));
                    var modalEl = window.FindFirst(TreeScope.Children, modalCond);
                    if (modalEl != null)
                        return new ActionResult(true, "BLOCKED_MODAL", preHash, postHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Modal dialog detected after action.", postSnap);

                    return new ActionResult(true, "CHANGED", preHash, postHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), null, postSnap);
                }
            }
            catch { }
        }

        return new ActionResult(true, "NO_EFFECT", preHash, postHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
            "UIA tree hash unchanged after settle window.", postSnap);
    }

    public static ActionResult WaitForCondition(IntPtr hwnd, WaitForPredicate pred)
    {
        var sw = Stopwatch.StartNew();
        if (hwnd == IntPtr.Zero || !Win32Native.IsWindow(hwnd))
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", sw.Elapsed.TotalMilliseconds, "Invalid HWND for wait_for.");

        var window = AutomationElement.FromHandle(hwnd);
        int timeout = Math.Clamp(pred.TimeoutMs, 100, 15000);
        SnapshotDto? latest = null;

        while (true)
        {
            latest = ScanWindowCached(window);
            bool matched;
            if (!string.IsNullOrWhiteSpace(pred.TreeHashChangedFrom))
            {
                matched = !string.Equals(latest.TreeHash, pred.TreeHashChangedFrom, StringComparison.Ordinal);
            }
            else
            {
                bool anyEl = latest.Elements.Any(e =>
                    (string.IsNullOrWhiteSpace(pred.AutomationId) || string.Equals(e.AutomationId, pred.AutomationId, StringComparison.Ordinal)) &&
                    (string.IsNullOrWhiteSpace(pred.ControlType) || string.Equals(e.ControlType, pred.ControlType, StringComparison.OrdinalIgnoreCase)) &&
                    (string.IsNullOrWhiteSpace(pred.NameContains) || e.Name.Contains(pred.NameContains, StringComparison.OrdinalIgnoreCase)));
                matched = pred.Disappeared ? !anyEl : anyEl;
            }

            if (matched)
            {
                return new ActionResult(true, "WAIT_SATISFIED", latest.TreeHash, latest.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    "Predicate matched.", latest);
            }
            if (sw.ElapsedMilliseconds >= timeout)
                break;
            Thread.Sleep(50);
        }

        return new ActionResult(false, "WAIT_TIMEOUT", latest?.TreeHash ?? "", latest?.TreeHash ?? "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
            $"wait_for timed out after {timeout}ms.", latest);
    }
}
