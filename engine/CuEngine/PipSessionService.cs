using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows.Automation;

namespace CuEngine;

internal static class PipSessionService
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    private static readonly object s_pipLock = new();
    private static IntPtr s_jobHandle = IntPtr.Zero;

    private static string SessionPath(string stateDir) => Path.Combine(stateDir, "pip_session.json");

    private static byte[] GetOrCreateSessionKey(string stateDir)
    {
        Directory.CreateDirectory(stateDir);
        string keyPath = Path.Combine(stateDir, "session.key");
        if (File.Exists(keyPath))
        {
            string hex = File.ReadAllText(keyPath, Encoding.UTF8).Trim();
            if (hex.Length >= 32)
                return Convert.FromHexString(hex);
        }
        byte[] key = RandomNumberGenerator.GetBytes(32);
        File.WriteAllText(keyPath, Convert.ToHexString(key).ToLowerInvariant(), Utf8NoBom);
        return key;
    }

    private static string ComputeSessionHmac(byte[] key, PipSessionState st)
    {
        var canonicalPayload = new
        {
            active = st.Active,
            sessionId = st.SessionId ?? string.Empty,
            mode = st.Mode ?? string.Empty,
            desktopIsolationSupported = st.DesktopIsolationSupported,
            allowedWindows = st.AllowedWindows
                .Select(w => new { hwnd = NormalizeHwndHex(w.Hwnd), pid = w.Pid, processName = w.ProcessName ?? "", title = w.Title ?? "" })
                .ToList(),
            managedPids = st.ManagedPids,
            updatedAtMs = st.UpdatedAtMs
        };
        string raw = JsonSerializer.Serialize(canonicalPayload, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            WriteIndented = false
        });
        using var hmac = new HMACSHA256(key);
        byte[] digest = hmac.ComputeHash(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    private static string NormalizeHwndHex(string? hwndHex)
    {
        if (string.IsNullOrWhiteSpace(hwndHex))
            return string.Empty;
        try
        {
            IntPtr h = UiaService.ParseHwnd(hwndHex);
            return $"0x{h.ToInt64():X8}";
        }
        catch
        {
            return hwndHex.Trim().ToUpperInvariant();
        }
    }

    private static void SaveSignedState(string stateDir, PipSessionState st)
    {
        byte[] key = GetOrCreateSessionKey(stateDir);
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var updated = st with { UpdatedAtMs = nowMs, SessionHmac = null };
        string sig = ComputeSessionHmac(key, updated);
        var signed = updated with { SessionHmac = sig };
        string path = SessionPath(stateDir);
        string tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(signed, JsonOpts), Utf8NoBom);
        File.Move(tmp, path, overwrite: true);
    }

    public static bool TryLoadVerifiedSession(
        string? stateDir,
        out PipSessionState? session,
        out string status,
        out string detail)
    {
        session = null;
        if (string.IsNullOrWhiteSpace(stateDir))
        {
            status = "OK";
            detail = string.Empty;
            return true;
        }

        string path = SessionPath(stateDir);
        if (!File.Exists(path))
        {
            status = "OK";
            detail = string.Empty;
            return true;
        }

        string keyPath = Path.Combine(stateDir, "session.key");
        if (!File.Exists(keyPath))
        {
            status = "PIP_SESSION_TAMPERED";
            detail = "pip_session.json exists without session.key.";
            return false;
        }

        try
        {
            string raw = File.ReadAllText(path, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<PipSessionState>(raw, JsonOpts);
            if (parsed == null || string.IsNullOrWhiteSpace(parsed.SessionHmac))
            {
                status = "PIP_SESSION_TAMPERED";
                detail = "pip_session.json missing HMAC signature.";
                return false;
            }

            byte[] key = Convert.FromHexString(File.ReadAllText(keyPath, Encoding.UTF8).Trim());
            string expected = ComputeSessionHmac(key, parsed);
            byte[] expBytes = Encoding.UTF8.GetBytes(expected);
            byte[] actBytes = Encoding.UTF8.GetBytes(parsed.SessionHmac.Trim().ToLowerInvariant());
            if (expBytes.Length != actBytes.Length || !CryptographicOperations.FixedTimeEquals(expBytes, actBytes))
            {
                status = "PIP_SESSION_TAMPERED";
                detail = "pip_session.json HMAC verification failed.";
                return false;
            }

            session = parsed;
            status = "OK";
            detail = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            status = "PIP_SESSION_TAMPERED";
            detail = $"Corrupted pip_session.json: {ex.Message}";
            return false;
        }
    }

    public static bool ValidateWindowAccess(
        string? stateDir,
        IntPtr hwnd,
        int pid,
        out string status,
        out string detail)
    {
        lock (s_pipLock)
        {
            if (!TryLoadVerifiedSession(stateDir, out var session, out status, out detail))
                return false;

            if (session == null || !session.Active)
            {
                status = "OK";
                detail = string.Empty;
                return true;
            }

            string targetHex = $"0x{hwnd.ToInt64():X8}";
            bool allowedByHwnd = session.AllowedWindows.Any(w =>
                string.Equals(NormalizeHwndHex(w.Hwnd), targetHex, StringComparison.OrdinalIgnoreCase));
            bool allowedByPid = pid > 0 && (
                session.ManagedPids.Contains(pid) ||
                session.AllowedWindows.Any(w => w.Pid == pid));

            if (allowedByHwnd || allowedByPid)
            {
                status = "OK";
                detail = string.Empty;
                return true;
            }

            status = "PIP_ISOLATION_VIOLATION";
            detail = $"Window {targetHex} (pid={pid}) is outside active PiP session '{session.SessionId}'.";
            return false;
        }
    }

    public static List<WindowDto> FilterWindows(string? stateDir, List<WindowDto> windows)
    {
        lock (s_pipLock)
        {
            if (!TryLoadVerifiedSession(stateDir, out var session, out _, out _))
                return new List<WindowDto>();
            if (session == null || !session.Active)
                return windows;

            return windows.Where(w =>
            {
                string wh = NormalizeHwndHex(w.Hwnd);
                return session.AllowedWindows.Any(aw => string.Equals(NormalizeHwndHex(aw.Hwnd), wh, StringComparison.OrdinalIgnoreCase)) ||
                       session.ManagedPids.Contains(w.Pid);
            }).ToList();
        }
    }

    private static void EnsureJobObject()
    {
        if (s_jobHandle != IntPtr.Zero)
            return;

        IntPtr hJob = Win32Native.CreateJobObjectW(IntPtr.Zero, null);
        if (hJob != IntPtr.Zero)
        {
            var info = new Win32Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = Win32Native.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            uint cb = (uint)Marshal.SizeOf<Win32Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
            Win32Native.SetInformationJobObject(hJob, Win32Native.JobObjectExtendedLimitInformation, ref info, cb);
            s_jobHandle = hJob;
        }
    }

    public static PipCommandResult ExecuteCommand(PipCommandRequest req)
    {
        string stateDir = string.IsNullOrWhiteSpace(req.StateDir)
            ? Path.Combine(Directory.GetCurrentDirectory(), ".cu_state")
            : req.StateDir!;
        string action = (req.Action ?? string.Empty).Trim().ToLowerInvariant();

        lock (s_pipLock)
        {
            switch (action)
            {
                case "status":
                {
                    if (!TryLoadVerifiedSession(stateDir, out var cur, out string stCode, out string stDetail))
                        return new PipCommandResult(false, stCode, null, stDetail, false);
                    bool probeOk = Win32Native.ProbeSecondaryDesktopCreation(out string probeDiag);
                    return new PipCommandResult(true, cur?.Active == true ? "PIP_ACTIVE" : "PIP_INACTIVE", cur, probeDiag, probeOk);
                }

                case "start":
                {
                    if (!CaptureService.CheckStateLocks(stateDir, out string lockSt, out string lockDet))
                        return new PipCommandResult(false, lockSt, null, lockDet);

                    EnsureJobObject();
                    bool probeOk = Win32Native.ProbeSecondaryDesktopCreation(out string probeDiag);
                    string reqMode = string.IsNullOrWhiteSpace(req.Mode) ? "job_window_fence" : req.Mode.Trim().ToLowerInvariant();
                    string effectiveMode = (reqMode == "secondary_desktop" && probeOk) ? "secondary_desktop" : "job_window_fence";

                    var session = new PipSessionState(
                        Active: true,
                        SessionId: $"pip_{Guid.NewGuid():N}"[..16],
                        Mode: effectiveMode,
                        DesktopIsolationSupported: probeOk,
                        AllowedWindows: new List<PipWindowRef>(),
                        ManagedPids: new List<int>(),
                        UpdatedAtMs: DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
                    );
                    SaveSignedState(stateDir, session);
                    TryLoadVerifiedSession(stateDir, out var saved, out _, out _);
                    return new PipCommandResult(true, "PIP_STARTED", saved, probeDiag, probeOk);
                }

                case "attach":
                {
                    if (!TryLoadVerifiedSession(stateDir, out var cur, out string stCode, out string stDetail))
                        return new PipCommandResult(false, stCode, null, stDetail);
                    if (cur == null || !cur.Active)
                        return new PipCommandResult(false, "PIP_NOT_ACTIVE", cur, "Start a PiP session first with 'cu pip start'.");

                    var winEl = UiaService.ResolveWindow(req.Hwnd, req.App);
                    if (winEl == null)
                        return new PipCommandResult(false, "WINDOW_NOT_FOUND", cur, "No matching visible window found to attach.");

                    var winDto = UiaService.BuildWindowDto(winEl);
                    if (PolicyGuard.IsL3Window(winDto.ProcessName, winDto.Title, stateDir))
                        return new PipCommandResult(false, "DENIED_L3", cur, "L3 sensitive window cannot be attached to PiP.");

                    string normHwnd = NormalizeHwndHex(winDto.Hwnd);
                    var allowed = new List<PipWindowRef>(cur.AllowedWindows);
                    if (!allowed.Any(w => string.Equals(NormalizeHwndHex(w.Hwnd), normHwnd, StringComparison.OrdinalIgnoreCase)))
                    {
                        allowed.Add(new PipWindowRef(normHwnd, winDto.Pid, winDto.ProcessName, winDto.Title));
                    }
                    var next = cur with { AllowedWindows = allowed };
                    SaveSignedState(stateDir, next);
                    TryLoadVerifiedSession(stateDir, out var saved, out _, out _);
                    return new PipCommandResult(true, "PIP_ATTACHED", saved, $"Attached {normHwnd} ({winDto.ProcessName}).", cur.DesktopIsolationSupported);
                }

                case "detach":
                {
                    if (!TryLoadVerifiedSession(stateDir, out var cur, out string stCode, out string stDetail))
                        return new PipCommandResult(false, stCode, null, stDetail);
                    if (cur == null || !cur.Active)
                        return new PipCommandResult(false, "PIP_NOT_ACTIVE", cur, "No active PiP session.");

                    string normHwnd = NormalizeHwndHex(req.Hwnd);
                    var allowed = cur.AllowedWindows
                        .Where(w => !string.Equals(NormalizeHwndHex(w.Hwnd), normHwnd, StringComparison.OrdinalIgnoreCase))
                        .ToList();
                    var next = cur with { AllowedWindows = allowed };
                    SaveSignedState(stateDir, next);
                    TryLoadVerifiedSession(stateDir, out var saved, out _, out _);
                    return new PipCommandResult(true, "PIP_DETACHED", saved, $"Detached {normHwnd}.", cur.DesktopIsolationSupported);
                }

                case "launch":
                {
                    if (!CaptureService.CheckStateLocks(stateDir, out string lockSt, out string lockDet))
                        return new PipCommandResult(false, lockSt, null, lockDet);
                    if (!TryLoadVerifiedSession(stateDir, out var cur, out string stCode, out string stDetail))
                        return new PipCommandResult(false, stCode, null, stDetail);
                    if (cur == null || !cur.Active)
                        return new PipCommandResult(false, "PIP_NOT_ACTIVE", cur, "Start a PiP session before launching isolated apps.");

                    if (PolicyGuard.IsBlockedPipExecutable(req.Executable, out string blkStatus, out string blkReason, stateDir))
                        return new PipCommandResult(false, blkStatus, cur, blkReason);

                    var argList = req.Args ?? new List<string>();
                    if (!PolicyProfile.Current(stateDir).EffectiveAllowL3)
                    {
                        foreach (string a in argList)
                        {
                            if (PolicyGuard.IsL3SensitiveText(a))
                                return new PipCommandResult(false, "DENIED_L3", cur, "L3 sensitive secret in launch arguments is denied.");
                        }
                    }

                    EnsureJobObject();
                    var psi = new ProcessStartInfo
                    {
                        FileName = req.Executable!.Trim(),
                        UseShellExecute = false
                    };
                    foreach (string a in argList)
                        psi.ArgumentList.Add(a);

                    Process? proc = Process.Start(psi);
                    if (proc == null)
                        return new PipCommandResult(false, "PIP_LAUNCH_FAILED", cur, $"Failed to start '{req.Executable}'.");

                    bool jobAssigned = false;
                    if (s_jobHandle != IntPtr.Zero)
                    {
                        jobAssigned = Win32Native.AssignProcessToJobObject(s_jobHandle, proc.Handle);
                    }

                    var pids = new List<int>(cur.ManagedPids);
                    if (!pids.Contains(proc.Id))
                        pids.Add(proc.Id);

                    var allowed = new List<PipWindowRef>(cur.AllowedWindows);
                    // Wait briefly for GUI main window if any (up to 1200ms)
                    var swWait = Stopwatch.StartNew();
                    while (swWait.ElapsedMilliseconds < 1200 && !proc.HasExited)
                    {
                        proc.Refresh();
                        if (proc.MainWindowHandle != IntPtr.Zero)
                        {
                            string wh = $"0x{proc.MainWindowHandle.ToInt64():X8}";
                            allowed.Add(new PipWindowRef(wh, proc.Id, Win32Native.SafeGetProcessName(proc.Id), proc.MainWindowTitle ?? string.Empty));
                            break;
                        }
                        Thread.Sleep(40);
                    }

                    var next = cur with { AllowedWindows = allowed, ManagedPids = pids };
                    SaveSignedState(stateDir, next);
                    TryLoadVerifiedSession(stateDir, out var saved, out _, out _);
                    return new PipCommandResult(true, "PIP_LAUNCHED", saved, $"Launched pid={proc.Id} (jobAssigned={jobAssigned}).", cur.DesktopIsolationSupported);
                }

                case "stop":
                {
                    TryLoadVerifiedSession(stateDir, out var cur, out _, out _);
                    if (req.KillApps)
                    {
                        if (s_jobHandle != IntPtr.Zero)
                        {
                            Win32Native.TerminateJobObject(s_jobHandle, 1);
                            Win32Native.CloseHandle(s_jobHandle);
                            s_jobHandle = IntPtr.Zero;
                        }
                        if (cur != null)
                        {
                            foreach (int pid in cur.ManagedPids)
                            {
                                try
                                {
                                    using var p = Process.GetProcessById(pid);
                                    if (!p.HasExited)
                                        p.Kill(entireProcessTree: true);
                                }
                                catch { }
                            }
                        }
                    }

                    var inactive = new PipSessionState(
                        Active: false,
                        SessionId: cur?.SessionId ?? string.Empty,
                        Mode: cur?.Mode ?? "job_window_fence",
                        DesktopIsolationSupported: cur?.DesktopIsolationSupported ?? false,
                        AllowedWindows: new List<PipWindowRef>(),
                        ManagedPids: new List<int>(),
                        UpdatedAtMs: DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
                    );
                    SaveSignedState(stateDir, inactive);
                    TryLoadVerifiedSession(stateDir, out var saved, out _, out _);
                    return new PipCommandResult(true, "PIP_STOPPED", saved, req.KillApps ? "PiP session stopped and managed processes terminated." : "PiP session stopped.", cur?.DesktopIsolationSupported ?? false);
                }

                default:
                    return new PipCommandResult(false, "UNSUPPORTED_PIP_ACTION", null, $"Unknown pip action '{req.Action}'.");
            }
        }
    }
}
