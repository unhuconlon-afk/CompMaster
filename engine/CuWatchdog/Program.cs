using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace CuWatchdog;

internal static class Program
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = false
    };

    private static readonly object s_workerLock = new();
    private static IntPtr s_workerJob = IntPtr.Zero;
    private static Process? s_workerProc;
    private static DateTime s_workerStartedUtc = DateTime.MinValue;
    private static volatile bool s_latched;

    private static string? GetArg(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    private static bool HasFlag(string[] args, string flag)
    {
        return args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));
    }

    private static IntPtr CreateKillOnCloseJob()
    {
        IntPtr job = WatchdogNative.CreateJobObjectW(IntPtr.Zero, null);
        if (job == IntPtr.Zero)
            return IntPtr.Zero;

        var info = new WatchdogNative.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags = WatchdogNative.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        uint size = (uint)Marshal.SizeOf<WatchdogNative.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        WatchdogNative.SetInformationJobObject(job, WatchdogNative.JobObjectExtendedLimitInformation, ref info, size);
        return job;
    }

    private static void WriteKillSwitchFile(string stateDir, string reason)
    {
        Directory.CreateDirectory(stateDir);
        string killPath = Path.Combine(stateDir, "KILL_SWITCH");
        string tmpPath = killPath + ".tmp";
        string payload = JsonSerializer.Serialize(new
        {
            source = "watchdog",
            reason,
            watchdogPid = Environment.ProcessId,
            timestampUtc = DateTime.UtcNow.ToString("O")
        }, JsonOpts);
        File.WriteAllText(tmpPath, payload, Utf8NoBom);
        File.Move(tmpPath, killPath, overwrite: true);
    }

    private static void AppendWatchdogLog(string stateDir, string status, string detail)
    {
        try
        {
            Directory.CreateDirectory(stateDir);
            string logPath = Path.Combine(stateDir, "watchdog_events.jsonl");
            string line = JsonSerializer.Serialize(new
            {
                tsMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                status,
                detail,
                watchdogPid = Environment.ProcessId
            }, JsonOpts);
            File.AppendAllText(logPath, line + "\n", Utf8NoBom);
        }
        catch { }
    }

    private static void TerminateWorkerLocked()
    {
        if (s_workerJob != IntPtr.Zero)
        {
            try { WatchdogNative.TerminateJobObject(s_workerJob, 1); } catch { }
            try { WatchdogNative.CloseHandle(s_workerJob); } catch { }
            s_workerJob = IntPtr.Zero;
        }
        if (s_workerProc != null)
        {
            try
            {
                if (!s_workerProc.HasExited)
                    s_workerProc.Kill(entireProcessTree: true);
            }
            catch { }
            try { s_workerProc.Dispose(); } catch { }
            s_workerProc = null;
        }
    }

    private static void TriggerEmergencyStop(string stateDir, string reason, bool beep)
    {
        // One-Way Latch: repeated presses ALWAYS keep the system halted (never toggles back on).
        s_latched = true;
        try { WriteKillSwitchFile(stateDir, reason); } catch { }

        lock (s_workerLock)
        {
            TerminateWorkerLocked();
        }

        WatchdogNative.ReleaseAllInputsSafely();
        AppendWatchdogLog(stateDir, "EMERGENCY_STOP", reason);

        if (beep)
        {
            try { WatchdogNative.MessageBeep(WatchdogNative.MB_ICONHAND); } catch { }
        }
    }

    private static bool StartWorkerLocked(string enginePath, string stateDir, out int workerPid)
    {
        workerPid = 0;
        TerminateWorkerLocked();

        string hbPath = Path.Combine(stateDir, "daemon.heartbeat");
        try
        {
            File.WriteAllText(hbPath, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(), Utf8NoBom);
        }
        catch { }

        var psi = new ProcessStartInfo
        {
            FileName = enginePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = false,
            RedirectStandardError = false
        };
        psi.ArgumentList.Add("daemon");
        psi.ArgumentList.Add("--state-dir");
        psi.ArgumentList.Add(stateDir);
        psi.ArgumentList.Add("--supervised-by-watchdog");

        Process? proc = Process.Start(psi);
        if (proc == null)
            return false;

        IntPtr job = CreateKillOnCloseJob();
        if (job != IntPtr.Zero)
        {
            WatchdogNative.AssignProcessToJobObject(job, proc.Handle);
        }

        s_workerJob = job;
        s_workerProc = proc;
        s_workerStartedUtc = DateTime.UtcNow;
        workerPid = proc.Id;
        AppendWatchdogLog(stateDir, "WORKER_STARTED", $"CuEngine PID={workerPid}");
        return true;
    }

    private static (bool CornerEnabled, int CornerHoldMs, bool TripleEscEnabled, int TripleEscWindowMs, int HeartbeatTimeoutMs) LoadWatchdogSettings(string stateDir)
    {
        bool cornerEnabled = true;
        int cornerHoldMs = 350;
        bool tripleEscEnabled = true;
        int tripleEscWindowMs = 600;
        int heartbeatTimeoutMs = 5000;

        string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string sysPath = Path.Combine(string.IsNullOrWhiteSpace(progData) ? @"C:\ProgramData" : progData, "LocalComputerUse", "policy_profile.json");
        string localPath = Path.Combine(stateDir, "policy_profile.json");
        string? cfgPath = File.Exists(sysPath) ? sysPath : (File.Exists(localPath) ? localPath : null);
        if (cfgPath != null)
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(cfgPath));
                if (doc.RootElement.TryGetProperty("watchdog", out var wd) && wd.ValueKind == JsonValueKind.Object)
                {
                    if (wd.TryGetProperty("cornerPanicEnabled", out var cpe) && cpe.ValueKind is JsonValueKind.True or JsonValueKind.False)
                        cornerEnabled = cpe.GetBoolean();
                    if (wd.TryGetProperty("cornerHoldMs", out var chm) && chm.TryGetInt32(out int chVal))
                        cornerHoldMs = Math.Clamp(chVal, 100, 3000);
                    if (wd.TryGetProperty("tripleEscEnabled", out var tee) && tee.ValueKind is JsonValueKind.True or JsonValueKind.False)
                        tripleEscEnabled = tee.GetBoolean();
                    if (wd.TryGetProperty("tripleEscWindowMs", out var tew) && tew.TryGetInt32(out int teVal))
                        tripleEscWindowMs = Math.Clamp(teVal, 200, 2000);
                    if (wd.TryGetProperty("heartbeatTimeoutMs", out var hbt) && hbt.TryGetInt32(out int hbVal))
                        heartbeatTimeoutMs = Math.Clamp(hbVal, 1000, 60000);
                }
            }
            catch { }
        }
        return (cornerEnabled, cornerHoldMs, tripleEscEnabled, tripleEscWindowMs, heartbeatTimeoutMs);
    }

    public static int Main(string[] args)
    {
        string stateDir = GetArg(args, "--state-dir") ?? Path.Combine(Directory.GetCurrentDirectory(), ".cu_state");
        string? enginePath = GetArg(args, "--engine");
        if (string.IsNullOrWhiteSpace(enginePath))
        {
            string sibling = Path.Combine(AppContext.BaseDirectory, "CuEngine.exe");
            enginePath = File.Exists(sibling)
                ? sibling
                : Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "engine", "CuEngine", "bin", "Release", "net9.0-windows", "CuEngine.exe"));
        }

        if (!File.Exists(enginePath))
        {
            Console.Error.WriteLine(JsonSerializer.Serialize(new { ok = false, status = "ENGINE_NOT_FOUND", enginePath }, JsonOpts));
            return 2;
        }

        Directory.CreateDirectory(stateDir);
        File.WriteAllText(Path.Combine(stateDir, "watchdog.pid"), Environment.ProcessId.ToString(), Utf8NoBom);

        var (cfgCorner, cfgCornerHoldMs, cfgTripleEsc, cfgTripleEscMs, cfgHeartbeatMs) = LoadWatchdogSettings(stateDir);
        bool enableHotkeys = !HasFlag(args, "--no-hotkey");
        bool enableCorner = cfgCorner && !HasFlag(args, "--no-corner");
        bool enableTripleEsc = cfgTripleEsc && !HasFlag(args, "--no-triple-esc");
        bool enableBeep = !HasFlag(args, "--silent");
        int heartbeatTimeoutMs = int.TryParse(GetArg(args, "--heartbeat-ms"), out int hbArg)
            ? Math.Clamp(hbArg, 500, 60000)
            : cfgHeartbeatMs;

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        // Start supervised CuEngine worker unless KILL_SWITCH is already latched
        string killPath = Path.Combine(stateDir, "KILL_SWITCH");
        string triggerPath = Path.Combine(stateDir, "WATCHDOG_TRIGGER");
        string hbPath = Path.Combine(stateDir, "daemon.heartbeat");
        int initialWorkerPid = 0;

        if (File.Exists(killPath))
        {
            s_latched = true;
        }
        else
        {
            lock (s_workerLock)
            {
                StartWorkerLocked(enginePath, stateDir, out initialWorkerPid);
            }
        }

        // Trigger 1: Dedicated OS Kernel Hotkey Thread (Win+Alt+K & Ctrl+Alt+Pause, One-Way Latch)
        if (enableHotkeys)
        {
            var hotkeyThread = new Thread(() =>
            {
                bool reg1 = WatchdogNative.RegisterHotKey(IntPtr.Zero, 1, WatchdogNative.MOD_WIN | WatchdogNative.MOD_ALT | WatchdogNative.MOD_NOREPEAT, WatchdogNative.VK_K);
                bool reg2 = WatchdogNative.RegisterHotKey(IntPtr.Zero, 2, WatchdogNative.MOD_CONTROL | WatchdogNative.MOD_ALT | WatchdogNative.MOD_NOREPEAT, WatchdogNative.VK_PAUSE);
                try
                {
                    while (!cts.IsCancellationRequested)
                    {
                        while (WatchdogNative.PeekMessageW(out var msg, IntPtr.Zero, WatchdogNative.WM_HOTKEY, WatchdogNative.WM_HOTKEY, 1))
                        {
                            if (msg.message == WatchdogNative.WM_HOTKEY)
                            {
                                string reason = msg.wParam.ToInt32() == 2 ? "HOTKEY_CTRL_ALT_PAUSE" : "HOTKEY_WIN_ALT_K";
                                TriggerEmergencyStop(stateDir, reason, enableBeep);
                            }
                        }
                        Thread.Sleep(25);
                    }
                }
                finally
                {
                    if (reg1) WatchdogNative.UnregisterHotKey(IntPtr.Zero, 1);
                    if (reg2) WatchdogNative.UnregisterHotKey(IntPtr.Zero, 2);
                }
            })
            { IsBackground = true };
            hotkeyThread.Start();
        }

        // Trigger 2: Hardware Panic Polling Thread (25ms): Top-Left Corner Panic + Triple-Esc
        if (enableCorner || enableTripleEsc)
        {
            var panicThread = new Thread(() =>
            {
                DateTime? cornerEnteredUtc = null;
                var escPresses = new Queue<long>();
                bool prevEscDown = false;

                while (!cts.IsCancellationRequested)
                {
                    if (enableCorner && WatchdogNative.GetCursorPos(out var pt))
                    {
                        if (pt.X <= 2 && pt.Y <= 2)
                        {
                            cornerEnteredUtc ??= DateTime.UtcNow;
                            if ((DateTime.UtcNow - cornerEnteredUtc.Value).TotalMilliseconds >= cfgCornerHoldMs)
                            {
                                TriggerEmergencyStop(stateDir, "CORNER_PANIC_TOP_LEFT", enableBeep);
                                cornerEnteredUtc = null;
                            }
                        }
                        else
                        {
                            cornerEnteredUtc = null;
                        }
                    }

                    if (enableTripleEsc)
                    {
                        bool escDown = (WatchdogNative.GetAsyncKeyState(WatchdogNative.VK_ESCAPE) & 0x8000) != 0;
                        if (escDown && !prevEscDown)
                        {
                            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                            escPresses.Enqueue(nowMs);
                            while (escPresses.Count > 0 && nowMs - escPresses.Peek() > cfgTripleEscMs)
                                escPresses.Dequeue();
                            if (escPresses.Count >= 3)
                            {
                                escPresses.Clear();
                                TriggerEmergencyStop(stateDir, "TRIPLE_ESC_PANIC", enableBeep);
                            }
                        }
                        prevEscDown = escDown;
                    }

                    Thread.Sleep(25);
                }
            })
            { IsBackground = true };
            panicThread.Start();
        }

        Console.WriteLine(JsonSerializer.Serialize(new
        {
            status = "WATCHDOG_READY",
            watchdogPid = Environment.ProcessId,
            workerPid = initialWorkerPid,
            stateDir,
            hotkeys = enableHotkeys ? new[] { "Win+Alt+K", "Ctrl+Alt+Pause" } : Array.Empty<string>(),
            cornerPanic = enableCorner,
            tripleEsc = enableTripleEsc,
            heartbeatTimeoutMs
        }, JsonOpts));
        Console.Out.Flush();

        // Trigger 3 & Supervisor Loop (200ms)
        try
        {
            while (!cts.IsCancellationRequested)
            {
                // Support deterministic test/external emergency signal file
                if (File.Exists(triggerPath))
                {
                    string trigReason = "EXTERNAL_WATCHDOG_TRIGGER";
                    try
                    {
                        string txt = File.ReadAllText(triggerPath, Encoding.UTF8).Trim();
                        if (!string.IsNullOrWhiteSpace(txt)) trigReason = txt;
                        File.Delete(triggerPath);
                    }
                    catch { }
                    TriggerEmergencyStop(stateDir, trigReason, enableBeep);
                }

                bool killExists = File.Exists(killPath);
                if (killExists)
                {
                    if (!s_latched)
                    {
                        s_latched = true;
                        lock (s_workerLock)
                        {
                            TerminateWorkerLocked();
                        }
                        WatchdogNative.ReleaseAllInputsSafely();
                        AppendWatchdogLog(stateDir, "KILL_SWITCH_OBSERVED", "Worker terminated due to KILL_SWITCH file.");
                    }
                }
                else
                {
                    if (s_latched)
                    {
                        // User explicitly cleared KILL_SWITCH (via cu resume --reset-kill) -> relaunch clean worker
                        s_latched = false;
                        lock (s_workerLock)
                        {
                            StartWorkerLocked(enginePath, stateDir, out _);
                        }
                    }
                    else
                    {
                        bool workerDead = false;
                        bool heartbeatStale = false;
                        lock (s_workerLock)
                        {
                            if (s_workerProc == null || s_workerProc.HasExited)
                            {
                                workerDead = true;
                            }
                            else if ((DateTime.UtcNow - s_workerStartedUtc).TotalMilliseconds > Math.Max(heartbeatTimeoutMs, 2500))
                            {
                                if (File.Exists(hbPath))
                                {
                                    try
                                    {
                                        string rawHb = File.ReadAllText(hbPath, Encoding.UTF8).Trim();
                                        if (long.TryParse(rawHb, out long hbMs))
                                        {
                                            long ageMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - hbMs;
                                            if (ageMs > heartbeatTimeoutMs)
                                                heartbeatStale = true;
                                        }
                                    }
                                    catch { }
                                }
                            }
                        }

                        if (heartbeatStale)
                        {
                            TriggerEmergencyStop(stateDir, $"HEARTBEAT_TIMEOUT_{heartbeatTimeoutMs}MS", enableBeep);
                        }
                        else if (workerDead)
                        {
                            lock (s_workerLock)
                            {
                                StartWorkerLocked(enginePath, stateDir, out _);
                            }
                        }
                    }
                }

                Thread.Sleep(200);
            }
        }
        finally
        {
            lock (s_workerLock)
            {
                TerminateWorkerLocked();
            }
            try
            {
                string wp = Path.Combine(stateDir, "watchdog.pid");
                if (File.Exists(wp)) File.Delete(wp);
            }
            catch { }
        }

        return 0;
    }
}
