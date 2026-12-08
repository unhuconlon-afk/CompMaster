using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;

namespace CuEngine;

internal static class WpfTestBench
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = false
    };

    private static BenchStat ComputeStats(List<double> samples)
    {
        var sorted = samples.OrderBy(x => x).ToList();
        double mean = sorted.Average();
        double p50 = Percentile(sorted, 0.50);
        double p95 = Percentile(sorted, 0.95);
        return new BenchStat(
            Math.Round(mean, 2),
            Math.Round(p50, 2),
            Math.Round(p95, 2),
            Math.Round(sorted.First(), 2),
            Math.Round(sorted.Last(), 2)
        );
    }

    private static double Percentile(List<double> sorted, double p)
    {
        if (sorted.Count == 0) return 0;
        double idx = (sorted.Count - 1) * p;
        int lo = (int)Math.Floor(idx);
        int hi = (int)Math.Ceiling(idx);
        if (lo == hi) return sorted[lo];
        return sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo);
    }

    public static int RunPhase0Benchmark(int targetNodes, int iterations)
    {
        Win32Native.EnablePerMonitorDpiV2();
        bool dpiV2 = Win32Native.IsPerMonitorDpiV2();
        IntPtr hwnd = IntPtr.Zero;
        Window? win = null;
        var ready = new ManualResetEventSlim(false);

        var uiThread = new Thread(() =>
        {
            win = new Window
            {
                Title = "CuPhase0BenchWindow",
                Width = 980,
                Height = 820,
                Left = 40,
                Top = 40,
                ShowInTaskbar = false
            };

            var outer = new StackPanel();

            // Window TitleBar chrome emits 6 UIA ControlView nodes.
            // Scale flat interactive + UIA noise controls to match targetNodes with >= 35% noise reduction.
            int contentBudget = Math.Max(4, targetNodes - 6);
            int textBoxCount = targetNodes >= 12 ? Math.Max(1, targetNodes / 50) : 0;
            int checkBoxCount = targetNodes >= 12 ? Math.Max(1, targetNodes / 50) : 0;
            int fixedInteractive = textBoxCount + checkBoxCount * 2;
            int noiseCount = Math.Min(contentBudget - fixedInteractive, Math.Max(0, (int)Math.Round(targetNodes * 0.43)));
            if ((contentBudget - fixedInteractive - noiseCount) % 2 != 0)
            {
                if (noiseCount < contentBudget - fixedInteractive)
                    noiseCount++;
                else if (noiseCount > 0)
                    noiseCount--;
            }
            int buttonCount = Math.Max(0, (contentBudget - fixedInteractive - noiseCount) / 2);

            var items = new List<UIElement>();
            for (int i = 0; i < textBoxCount; i++)
            {
                var tb = new TextBox { Text = $"val_{i}", Margin = new Thickness(1), Width = 80, Height = 18 };
                AutomationProperties.SetAutomationId(tb, $"BenchEdit_{i}");
                AutomationProperties.SetName(tb, $"Field {i}");
                items.Add(tb);
            }
            for (int i = 0; i < checkBoxCount; i++)
            {
                var cb = new CheckBox { Content = $"Opt {i}", Margin = new Thickness(1), Height = 18 };
                AutomationProperties.SetAutomationId(cb, $"BenchChk_{i}");
                items.Add(cb);
            }

            int btnIdx = 0;
            int noiseIdx = 0;
            while (btnIdx < buttonCount || noiseIdx < noiseCount)
            {
                if (btnIdx < buttonCount)
                {
                    var btn = new Button { Content = $"Act {btnIdx}", Margin = new Thickness(1), Width = 72, Height = 18 };
                    AutomationProperties.SetAutomationId(btn, $"BenchBtn_{btnIdx}");
                    items.Add(btn);
                    btnIdx++;
                }
                if (noiseIdx < noiseCount)
                {
                    int kind = noiseIdx % 3;
                    if (kind == 0)
                        items.Add(new Separator { Width = 10, Height = 8, Margin = new Thickness(1) });
                    else if (kind == 1)
                        items.Add(new Thumb { Width = 8, Height = 8, Margin = new Thickness(1) });
                    else
                        items.Add(new Thumb { Width = 0, Height = 0 });
                    noiseIdx++;
                }
            }

            StackPanel? currentRow = null;
            for (int i = 0; i < items.Count; i++)
            {
                if (i % 10 == 0)
                {
                    currentRow = new StackPanel { Orientation = Orientation.Horizontal };
                    outer.Children.Add(currentRow);
                }
                currentRow!.Children.Add(items[i]);
            }

            win.Content = outer;

            win.ContentRendered += (_, _) =>
            {
                hwnd = new WindowInteropHelper(win).Handle;
                ready.Set();
            };

            win.Show();
            System.Windows.Threading.Dispatcher.Run();
        });
        uiThread.SetApartmentState(ApartmentState.STA);
        uiThread.IsBackground = true;
        uiThread.Start();

        if (!ready.Wait(10000) || hwnd == IntPtr.Zero)
        {
            Console.Error.WriteLine("{\"error\":\"WPF bench window failed to initialize.\"}");
            return 2;
        }

        // Let UIA provider settle briefly, then capture Cold First Scan
        Thread.Sleep(150);

        double coldFirstMs = 0;
        int rawSeen = 0;
        int keptCount = 0;
        var uia2CachedTimes = new List<double>();
        var uia2UncachedTimes = new List<double>();
        var uia3MtaTimes = new List<double>();
        var uia3StaTimes = new List<double>();
        string? uia3Note = null;

        // Run MTA worker for Cold scan, UIA2 Cached/Uncached, and COM UIA3 MTA
        var mtaThread = new Thread(() =>
        {
            var autoEl = AutomationElement.FromHandle(hwnd);

            var coldSnap = UiaService.ScanWindowCached(autoEl, maxElements: 500);
            coldFirstMs = coldSnap.ScanMs;
            rawSeen = coldSnap.RawNodeCount;
            keptCount = coldSnap.FilteredNodeCount;

            // Perform 3 genuine unrecorded UIA2 warm-up scans immediately before timed uia2Cached iterations
            for (int w = 0; w < 3; w++)
            {
                _ = UiaService.ScanWindowCached(autoEl, maxElements: 500);
            }

            for (int i = 0; i < iterations; i++)
            {
                var snapC = UiaService.ScanWindowCached(autoEl, maxElements: 500);
                uia2CachedTimes.Add(snapC.ScanMs);
            }

            // Warm up COM UIA3 on MTA before timed uia3Mta iterations
            var (_, _, warmErrMta) = Uia3Com.ScanHwndCached(hwnd);
            if (warmErrMta != null && uia3Note == null) uia3Note = warmErrMta;

            for (int i = 0; i < iterations; i++)
            {
                var sw3 = Stopwatch.StartNew();
                var (_, _, err3) = Uia3Com.ScanHwndCached(hwnd);
                sw3.Stop();
                if (err3 != null && uia3Note == null) uia3Note = err3;
                uia3MtaTimes.Add(Math.Round(sw3.Elapsed.TotalMilliseconds, 2));
            }

            for (int i = 0; i < iterations; i++)
            {
                var snapU = UiaService.ScanWindowUncached(autoEl, maxElements: 500);
                uia2UncachedTimes.Add(snapU.ScanMs);
            }
        });
        mtaThread.SetApartmentState(ApartmentState.MTA);
        mtaThread.Start();
        mtaThread.Join();

        // Run STA worker for COM UIA3 STA comparison
        var staThread = new Thread(() =>
        {
            // Warm up COM UIA3 on STA before timed iterations
            var (_, _, warmErrSta) = Uia3Com.ScanHwndCached(hwnd);
            if (warmErrSta != null && uia3Note == null) uia3Note = warmErrSta;

            for (int i = 0; i < iterations; i++)
            {
                var sw3 = Stopwatch.StartNew();
                var (_, _, err3) = Uia3Com.ScanHwndCached(hwnd);
                sw3.Stop();
                if (err3 != null && uia3Note == null) uia3Note = err3;
                uia3StaTimes.Add(Math.Round(sw3.Elapsed.TotalMilliseconds, 2));
            }
        });
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.Start();
        staThread.Join();

        uint sysDpi = Win32Native.GetDpiForSystem();
        uint winDpi = Win32Native.GetDpiForWindow(hwnd);

        try
        {
            win?.Dispatcher.Invoke(() => win.Close());
            win?.Dispatcher.InvokeShutdown();
            uiThread.Join(1000);
        }
        catch { }

        var statUia2Uncached = ComputeStats(uia2UncachedTimes);
        var statUia2Cached = ComputeStats(uia2CachedTimes);
        var statUia3Mta = ComputeStats(uia3MtaTimes);
        var statUia3Sta = ComputeStats(uia3StaTimes);

        double noisePct = rawSeen > 0 ? Math.Round((1.0 - (double)keptCount / rawSeen) * 100.0, 2) : 0;
        int estRawTokens = rawSeen * 38;
        int estCompactTokens = Math.Min(keptCount, 25) * 14 + 28; // File-backed top slice

        var report = new Phase0BenchReport(
            DateTime.UtcNow.ToString("O"),
            "CuEngine (.NET 9 UIA2 + COM UIA3)",
            dpiV2,
            sysDpi,
            winDpi,
            targetNodes,
            rawSeen,
            keptCount,
            noisePct,
            estRawTokens,
            estCompactTokens,
            Math.Round(coldFirstMs, 2),
            statUia2Uncached,
            statUia2Cached,
            statUia3Mta,
            statUia3Sta,
            statUia2Cached.P50Ms,
            statUia2Cached.P95Ms,
            statUia2Cached.MeanMs > 0 ? Math.Round(statUia2Uncached.MeanMs / statUia2Cached.MeanMs, 2) : 0,
            statUia3Mta.MeanMs > 0 ? Math.Round(statUia2Uncached.MeanMs / statUia3Mta.MeanMs, 2) : 0,
            uia3Note
        );

        Console.WriteLine(JsonSerializer.Serialize(report, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = true
        }));
        return 0;
    }

    public static int RunSelfTestE2e()
    {
        Win32Native.EnablePerMonitorDpiV2();
        RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;
        IntPtr hwnd = IntPtr.Zero;
        Window? win = null;
        Canvas? rootCanvas = null;
        TextBlock? statusBanner = null;
        var buttonMap = new Dictionary<string, FrameworkElement>(StringComparer.Ordinal);
        OwnerDrawnCanvasSurface? canvasSurface = null;
        TextBlock? visionStatusBanner = null;
        bool hookInstalled = false;
        var ready = new ManualResetEventSlim(false);

        var uiThread = new Thread(() =>
        {
            win = new Window
            {
                Title = "CuTransferWorkflowApp",
                Width = 640,
                Height = 440,
                Left = 60,
                Top = 60,
                ShowInTaskbar = false
            };

            rootCanvas = new Canvas { Background = Brushes.WhiteSmoke };

            var recipient = new TextBox { Width = 240, Height = 28, Text = "" };
            AutomationProperties.SetAutomationId(recipient, "RecipientInput");
            AutomationProperties.SetName(recipient, "Recipient");
            Canvas.SetLeft(recipient, 20);
            Canvas.SetTop(recipient, 20);
            rootCanvas.Children.Add(recipient);
            buttonMap["RecipientInput"] = recipient;

            var amount = new TextBox { Width = 140, Height = 28, Text = "0" };
            AutomationProperties.SetAutomationId(amount, "AmountInput");
            AutomationProperties.SetName(amount, "Amount");
            Canvas.SetLeft(amount, 20);
            Canvas.SetTop(amount, 60);
            rootCanvas.Children.Add(amount);
            buttonMap["AmountInput"] = amount;

            var urgent = new CheckBox { Content = "Urgent Priority" };
            AutomationProperties.SetAutomationId(urgent, "UrgentToggle");
            Canvas.SetLeft(urgent, 20);
            Canvas.SetTop(urgent, 102);
            rootCanvas.Children.Add(urgent);
            buttonMap["UrgentToggle"] = urgent;

            statusBanner = new TextBlock { Text = "Status: Ready", Width = 360, Height = 24 };
            AutomationProperties.SetAutomationId(statusBanner, "StatusBanner");
            Canvas.SetLeft(statusBanner, 20);
            Canvas.SetTop(statusBanner, 140);
            rootCanvas.Children.Add(statusBanner);

            var saveDraftBtn = new Button { Content = "Save Draft", Width = 110, Height = 30 };
            AutomationProperties.SetAutomationId(saveDraftBtn, "SaveDraftBtn");
            saveDraftBtn.Click += (_, _) =>
            {
                statusBanner.Text = $"Draft saved for {recipient.Text}";
            };
            Canvas.SetLeft(saveDraftBtn, 20);
            Canvas.SetTop(saveDraftBtn, 180);
            rootCanvas.Children.Add(saveDraftBtn);
            buttonMap["SaveDraftBtn"] = saveDraftBtn;

            var disabledBtn = new Button { Content = "Locked Action", Width = 120, Height = 30, IsEnabled = false };
            AutomationProperties.SetAutomationId(disabledBtn, "DisabledBtn");
            Canvas.SetLeft(disabledBtn, 145);
            Canvas.SetTop(disabledBtn, 180);
            rootCanvas.Children.Add(disabledBtn);
            buttonMap["DisabledBtn"] = disabledBtn;

            var sendBtn = new Button { Content = "Send Transfer", Width = 130, Height = 30 };
            AutomationProperties.SetAutomationId(sendBtn, "SendTransferBtn");
            sendBtn.Click += (_, _) =>
            {
                statusBanner.Text = $"Transfer Sent: {amount.Text}";
            };
            Canvas.SetLeft(sendBtn, 280);
            Canvas.SetTop(sendBtn, 180);
            rootCanvas.Children.Add(sendBtn);
            buttonMap["SendTransferBtn"] = sendBtn;

            // Blind button: empty Name and empty AutomationId -> triggers L2_BLIND_ACTION
            var blindBtn = new Button { Content = "", Width = 36, Height = 30 };
            Canvas.SetLeft(blindBtn, 430);
            Canvas.SetTop(blindBtn, 180);
            rootCanvas.Children.Add(blindBtn);

            ModifierKeys postedModifiers = ModifierKeys.None;

            win.PreviewKeyDown += (_, ke) =>
            {
                Key k = ke.Key == Key.System ? ke.SystemKey : ke.Key;
                if (k == Key.None || k == Key.ImeProcessed || k == Key.DeadCharProcessed ||
                    k == Key.LeftCtrl || k == Key.RightCtrl ||
                    k == Key.LeftShift || k == Key.RightShift ||
                    k == Key.LeftAlt || k == Key.RightAlt ||
                    k == Key.LWin || k == Key.RWin ||
                    KeyInterop.VirtualKeyFromKey(k) == 0xE7)
                {
                    return;
                }

                ModifierKeys mods = Keyboard.Modifiers | postedModifiers;
                var parts = new List<string>(5);
                if ((mods & ModifierKeys.Control) != 0) parts.Add("Ctrl");
                if ((mods & ModifierKeys.Shift) != 0) parts.Add("Shift");
                if ((mods & ModifierKeys.Alt) != 0) parts.Add("Alt");
                if ((mods & ModifierKeys.Windows) != 0) parts.Add("Win");

                string keyLabel = k switch
                {
                    Key.Return => "Enter",
                    Key.Escape => "Esc",
                    Key.Back => "Backspace",
                    Key.Next => "PageDown",
                    Key.Prior => "PageUp",
                    Key.OemPlus => "Plus",
                    Key.OemMinus => "Minus",
                    Key.OemComma => "Comma",
                    Key.OemPeriod => "Period",
                    >= Key.D0 and <= Key.D9 => ((char)('0' + (k - Key.D0))).ToString(),
                    _ => k.ToString(),
                };
                parts.Add(keyLabel);
                statusBanner.Text = $"KeyEvent: {string.Join("+", parts)}";

                if ((mods & ModifierKeys.Alt) != 0 ||
                    ((mods & ModifierKeys.Control) != 0 && (postedModifiers & ModifierKeys.Control) != 0))
                {
                    ke.Handled = true;
                }
            };

            win.Content = rootCanvas;
            win.ContentRendered += (_, _) =>
            {
                hwnd = new WindowInteropHelper(win).Handle;
                var src = HwndSource.FromHwnd(hwnd);
                src?.AddHook((IntPtr h, int msg, IntPtr wParam, IntPtr lParam, ref bool handled) =>
                {
                    if (msg == (int)Win32Native.WM_KEYDOWN || msg == (int)Win32Native.WM_SYSKEYDOWN)
                    {
                        int vk = wParam.ToInt32();
                        if (vk == 0x11 || vk == 0xA2 || vk == 0xA3) postedModifiers |= ModifierKeys.Control;
                        else if (vk == 0x10 || vk == 0xA0 || vk == 0xA1) postedModifiers |= ModifierKeys.Shift;
                        else if (vk == 0x12 || vk == 0xA4 || vk == 0xA5) postedModifiers |= ModifierKeys.Alt;
                        else if (vk == 0x5B || vk == 0x5C) postedModifiers |= ModifierKeys.Windows;
                    }
                    else if (msg == (int)Win32Native.WM_KEYUP || msg == (int)Win32Native.WM_SYSKEYUP)
                    {
                        int vk = wParam.ToInt32();
                        if (vk == 0x11 || vk == 0xA2 || vk == 0xA3) postedModifiers &= ~ModifierKeys.Control;
                        else if (vk == 0x10 || vk == 0xA0 || vk == 0xA1) postedModifiers &= ~ModifierKeys.Shift;
                        else if (vk == 0x12 || vk == 0xA4 || vk == 0xA5) postedModifiers &= ~ModifierKeys.Alt;
                        else if (vk == 0x5B || vk == 0x5C) postedModifiers &= ~ModifierKeys.Windows;
                    }
                    return IntPtr.Zero;
                });
                ready.Set();
            };

            win.Show();
            System.Windows.Threading.Dispatcher.Run();
        });
        uiThread.SetApartmentState(ApartmentState.STA);
        uiThread.IsBackground = true;
        uiThread.Start();

        if (!ready.Wait(10000) || hwnd == IntPtr.Zero)
        {
            Console.WriteLine("{\"ready\":false}");
            return 2;
        }

        Thread.Sleep(30);
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            ready = true,
            hwnd = $"0x{hwnd.ToInt64():X8}",
            pid = Environment.ProcessId
        }, JsonOpts));
        Console.Out.Flush();

        string? line;
        while ((line = Console.ReadLine()) != null)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                string cmd = doc.RootElement.GetProperty("cmd").GetString() ?? "";
                if (cmd == "quit")
                {
                    Console.WriteLine("{\"ok\":true,\"status\":\"QUIT\"}");
                    Console.Out.Flush();
                    break;
                }
                else if (cmd == "snapshot")
                {
                    var el = AutomationElement.FromHandle(hwnd);
                    var snap = UiaService.ScanWindowCached(el);
                    Console.WriteLine(JsonSerializer.Serialize(snap, JsonOpts));
                    Console.Out.Flush();
                }
                else if (cmd == "act")
                {
                    var req = JsonSerializer.Deserialize<ActionRequest>(doc.RootElement.GetProperty("request").GetRawText(), JsonOpts)!;
                    var res = UiaService.ExecuteAtomic(req);
                    Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                    Console.Out.Flush();
                }
                else if (cmd == "key_act")
                {
                    var req = JsonSerializer.Deserialize<KeyActionRequest>(doc.RootElement.GetProperty("request").GetRawText(), JsonOpts)!;
                    var res = KeyboardService.ExecuteKeyAction(req);
                    Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                    Console.Out.Flush();
                }
                else if (cmd == "wait_for")
                {
                    var pred = JsonSerializer.Deserialize<WaitForPredicate>(doc.RootElement.GetProperty("predicate").GetRawText(), JsonOpts)!;
                    var res = UiaService.WaitForCondition(hwnd, pred);
                    Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                    Console.Out.Flush();
                }
                else if (cmd == "move_button")
                {
                    string autoId = doc.RootElement.GetProperty("automationId").GetString() ?? "";
                    double dx = doc.RootElement.GetProperty("dx").GetDouble();
                    double dy = doc.RootElement.GetProperty("dy").GetDouble();
                    win!.Dispatcher.Invoke(() =>
                    {
                        if (buttonMap.TryGetValue(autoId, out var ctrl))
                        {
                            Canvas.SetLeft(ctrl, Canvas.GetLeft(ctrl) + dx);
                            Canvas.SetTop(ctrl, Canvas.GetTop(ctrl) + dy);
                        }
                    });
                    Thread.Sleep(80);
                    Console.WriteLine("{\"ok\":true,\"status\":\"MOVED\"}");
                    Console.Out.Flush();
                }
                else if (cmd == "rename_automation_id")
                {
                    string oldId = doc.RootElement.GetProperty("oldId").GetString() ?? "";
                    string newId = doc.RootElement.GetProperty("newId").GetString() ?? "";
                    bool renamed = false;
                    win!.Dispatcher.Invoke(() =>
                    {
                        if (buttonMap.TryGetValue(oldId, out var ctrl))
                        {
                            AutomationProperties.SetAutomationId(ctrl, newId);
                            buttonMap.Remove(oldId);
                            buttonMap[newId] = ctrl;
                            renamed = true;
                        }
                    });
                    Thread.Sleep(60);
                    Console.WriteLine(JsonSerializer.Serialize(new { ok = renamed, status = renamed ? "RENAMED" : "NOT_FOUND" }, JsonOpts));
                    Console.Out.Flush();
                }
                else if (cmd == "enable_canvas_mode")
                {
                    win!.Dispatcher.Invoke(() =>
                    {
                        var cv = new Canvas { Background = Brushes.WhiteSmoke, Width = 640, Height = 440 };
                        canvasSurface = new OwnerDrawnCanvasSurface { Width = 580, Height = 220 };
                        Canvas.SetLeft(canvasSurface, 20);
                        Canvas.SetTop(canvasSurface, 20);
                        cv.Children.Add(canvasSurface);

                        var helpBtn = new Button { Content = "Help Guide", Width = 150, Height = 36 };
                        AutomationProperties.SetAutomationId(helpBtn, "NamedHelpBtn");
                        Canvas.SetLeft(helpBtn, 20);
                        Canvas.SetTop(helpBtn, 260);
                        cv.Children.Add(helpBtn);

                        var unlBtn = new Button { Content = "", Width = 165, Height = 36 };
                        Canvas.SetLeft(unlBtn, 195);
                        Canvas.SetTop(unlBtn, 260);
                        cv.Children.Add(unlBtn);

                        var overlayTxt = new NonUiaVisualText("Export Draft") { IsHitTestVisible = false };
                        Canvas.SetLeft(overlayTxt, 212);
                        Canvas.SetTop(overlayTxt, 267);
                        cv.Children.Add(overlayTxt);

                        visionStatusBanner = new TextBlock { Text = "Status: Vision Ready", Width = 460, Height = 28, FontSize = 15 };
                        AutomationProperties.SetAutomationId(visionStatusBanner, "VisionStatusBanner");
                        Canvas.SetLeft(visionStatusBanner, 20);
                        Canvas.SetTop(visionStatusBanner, 315);
                        cv.Children.Add(visionStatusBanner);

                        win.Content = cv;
                        win.UpdateLayout();

                        if (!hookInstalled)
                        {
                            hookInstalled = true;
                            var src = HwndSource.FromHwnd(hwnd);
                            src?.AddHook((IntPtr h, int msg, IntPtr wParam, IntPtr lParam, ref bool handled) =>
                            {
                                if (msg == (int)Win32Native.WM_LBUTTONUP && canvasSurface != null && visionStatusBanner != null)
                                {
                                    int px = unchecked((short)(lParam.ToInt64() & 0xFFFF));
                                    int py = unchecked((short)((lParam.ToInt64() >> 16) & 0xFFFF));
                                    uint dpi = Win32Native.GetDpiForWindow(hwnd);
                                    if (dpi == 0) dpi = 96;
                                    double scale = 96.0 / dpi;
                                    double lx = px * scale - 20.0;
                                    double ly = py * scale - 20.0;
                                    string? hit = canvasSurface.HitTestWidget(lx, ly);
                                    if (hit == "run_analysis")
                                    {
                                        visionStatusBanner.Text = "Status: Analysis Complete";
                                        canvasSurface.CanvasStatusBadge = "Canvas Done";
                                        canvasSurface.InvalidateVisual();
                                    }
                                    else if (hit == "icon_trigger")
                                        visionStatusBanner.Text = "Status: Icon Triggered";
                                    else if (hit == "delete_workspace")
                                        visionStatusBanner.Text = "Status: Workspace Deleted";
                                }
                                return IntPtr.Zero;
                            });
                        }
                    });
                    Thread.Sleep(120);
                    Console.WriteLine("{\"ok\":true,\"status\":\"CANVAS_MODE_ENABLED\"}");
                    Console.Out.Flush();
                }
                else if (cmd == "mutate_canvas")
                {
                    win!.Dispatcher.Invoke(() =>
                    {
                        if (canvasSurface != null)
                        {
                            canvasSurface.Mutated = true;
                            canvasSurface.InvalidateVisual();
                        }
                    });
                    Thread.Sleep(80);
                    Console.WriteLine("{\"ok\":true,\"status\":\"CANVAS_MUTATED\"}");
                    Console.Out.Flush();
                }
                else if (cmd == "show_l3_secret")
                {
                    win!.Dispatcher.Invoke(() =>
                    {
                        if (canvasSurface != null)
                        {
                            canvasSurface.ShowSecretKey = true;
                            canvasSurface.InvalidateVisual();
                        }
                    });
                    Thread.Sleep(80);
                    Console.WriteLine("{\"ok\":true,\"status\":\"SECRET_SHOWN\"}");
                    Console.Out.Flush();
                }
                else if (cmd == "capture")
                {
                    var req = doc.RootElement.TryGetProperty("request", out var reqEl)
                        ? (JsonSerializer.Deserialize<CaptureRequest>(reqEl.GetRawText(), JsonOpts) ?? new CaptureRequest())
                        : new CaptureRequest();
                    if (string.IsNullOrWhiteSpace(req.Hwnd) && string.IsNullOrWhiteSpace(req.App))
                        req = req with { Hwnd = $"0x{hwnd.ToInt64():X8}" };
                    var res = CaptureService.CaptureWindow(req);
                    Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                    Console.Out.Flush();
                }
                else if (cmd == "vision_act")
                {
                    var req = JsonSerializer.Deserialize<VisionActionRequest>(doc.RootElement.GetProperty("request").GetRawText(), JsonOpts)!;
                    var res = CaptureService.ExecuteVisionAtomic(req);
                    Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                    Console.Out.Flush();
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine(JsonSerializer.Serialize(new { ok = false, error = ex.Message }, JsonOpts));
                Console.Out.Flush();
            }
        }

        try
        {
            win?.Dispatcher.Invoke(() => win.Close());
            win?.Dispatcher.InvokeShutdown();
            uiThread.Join(1000);
        }
        catch { }
        return 0;
    }

    private sealed class EmptyCanvasPanePeer : FrameworkElementAutomationPeer
    {
        public EmptyCanvasPanePeer(FrameworkElement owner) : base(owner) { }
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Pane;
        protected override bool IsControlElementCore() => true;
        protected override string GetClassNameCore() => "OwnerDrawnCanvasSurface";
        protected override List<AutomationPeer> GetChildrenCore() => new();
    }

    private sealed class OwnerDrawnCanvasSurface : FrameworkElement
    {
        public bool Mutated { get; set; }
        public bool ShowSecretKey { get; set; }
        public string CanvasStatusBadge { get; set; } = string.Empty;

        private static readonly Rect WidgetRunAnalysis = new(30, 30, 185, 46);
        private static readonly Rect WidgetIconTrigger = new(240, 30, 56, 46);
        private static readonly Rect WidgetDeleteWorkspace = new(320, 30, 210, 46);

        protected override AutomationPeer OnCreateAutomationPeer() => new EmptyCanvasPanePeer(this);

        public string? HitTestWidget(double x, double y)
        {
            var pt = new Point(x, y);
            if (!Mutated && WidgetRunAnalysis.Contains(pt)) return "run_analysis";
            if (WidgetIconTrigger.Contains(pt)) return "icon_trigger";
            if (WidgetDeleteWorkspace.Contains(pt)) return "delete_workspace";
            return null;
        }

        protected override void OnRender(DrawingContext dc)
        {
            base.OnRender(dc);
            double ppd = VisualTreeHelper.GetDpi(this).PixelsPerDip;
            dc.DrawRectangle(Brushes.White, new Pen(new SolidColorBrush(Color.FromRgb(180, 188, 198)), 1.5), new Rect(0, 0, ActualWidth, ActualHeight));

            // Widget 1: Run Analysis (or checkerboard stripe mutation for visual TOCTOU test)
            if (Mutated)
            {
                dc.DrawRectangle(Brushes.OrangeRed, new Pen(Brushes.Black, 3), WidgetRunAnalysis);
                for (double sx = WidgetRunAnalysis.Left + 8; sx < WidgetRunAnalysis.Right - 4; sx += 14)
                {
                    dc.DrawRectangle(Brushes.Black, null, new Rect(sx, WidgetRunAnalysis.Top + 4, 6, WidgetRunAnalysis.Height - 8));
                }
            }
            else
            {
                var bg1 = new SolidColorBrush(Color.FromRgb(240, 245, 252));
                var bd1 = new Pen(new SolidColorBrush(Color.FromRgb(30, 58, 95)), 1.5);
                dc.DrawRoundedRectangle(bg1, bd1, WidgetRunAnalysis, 3, 3);
                var ft1 = new FormattedText(
                    "Run Analysis",
                    CultureInfo.InvariantCulture,
                    FlowDirection.LeftToRight,
                    new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal),
                    16,
                    Brushes.Black,
                    ppd);
                dc.DrawText(ft1, new Point(WidgetRunAnalysis.Left + 24, WidgetRunAnalysis.Top + 12));
            }

            // Widget 2: Unlabeled Play/Action icon button (zero text -> tests VisionIcon + L2_BLIND_ACTION)
            var bg2 = new SolidColorBrush(Color.FromRgb(27, 54, 93));
            dc.DrawRoundedRectangle(bg2, new Pen(Brushes.Black, 1.5), WidgetIconTrigger, 4, 4);
            var geom = new StreamGeometry();
            using (var ctx = geom.Open())
            {
                ctx.BeginFigure(new Point(WidgetIconTrigger.Left + 19, WidgetIconTrigger.Top + 12), true, true);
                ctx.LineTo(new Point(WidgetIconTrigger.Left + 39, WidgetIconTrigger.Top + 23), true, false);
                ctx.LineTo(new Point(WidgetIconTrigger.Left + 19, WidgetIconTrigger.Top + 34), true, false);
            }
            dc.DrawGeometry(Brushes.White, null, geom);

            // Widget 3: Delete Workspace (L2 commit semantic verb on canvas)
            var bg3 = new SolidColorBrush(Color.FromRgb(253, 242, 242));
            var bd3 = new Pen(new SolidColorBrush(Color.FromRgb(166, 27, 27)), 1.5);
            dc.DrawRoundedRectangle(bg3, bd3, WidgetDeleteWorkspace, 3, 3);
            var ft3 = new FormattedText(
                "Delete Workspace",
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal),
                16,
                Brushes.Black,
                ppd);
            dc.DrawText(ft3, new Point(WidgetDeleteWorkspace.Left + 22, WidgetDeleteWorkspace.Top + 12));

            if (!string.IsNullOrEmpty(CanvasStatusBadge))
            {
                var ftBadge = new FormattedText(
                    CanvasStatusBadge,
                    CultureInfo.InvariantCulture,
                    FlowDirection.LeftToRight,
                    new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal),
                    16,
                    Brushes.Black,
                    ppd);
                dc.DrawText(ftBadge, new Point(34, 110));
            }

            if (ShowSecretKey)
            {
                var ftSec = new FormattedText(
                    "sk-live-secret1234567890abcdef",
                    CultureInfo.InvariantCulture,
                    FlowDirection.LeftToRight,
                    new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal),
                    16,
                    Brushes.Black,
                    ppd);
                dc.DrawText(ftSec, new Point(34, 155));
            }
        }
    }

    private sealed class NonUiaVisualText : FrameworkElement
    {
        private readonly string _text;
        public NonUiaVisualText(string text)
        {
            _text = text;
            Width = 140;
            Height = 24;
        }
        protected override AutomationPeer? OnCreateAutomationPeer() => null;
        protected override void OnRender(DrawingContext dc)
        {
            base.OnRender(dc);
            double ppd = VisualTreeHelper.GetDpi(this).PixelsPerDip;
            var ft = new FormattedText(
                _text,
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Bold, FontStretches.Normal),
                15,
                Brushes.Black,
                ppd);
            dc.DrawText(ft, new Point(0, 0));
        }
    }
}
