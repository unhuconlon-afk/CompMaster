using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace CuEngine;

internal static class DaemonServer
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private static readonly object s_nonceLock = new();
    private static readonly Dictionary<string, long> s_seenNonces = new(StringComparer.Ordinal);
    private static readonly object s_auditLock = new();
    private static string s_lastAuditHash = new('0', 64);
    private static bool s_supervisedByWatchdog = false;

    private static readonly HashSet<string> SafeGuiLaunchTargets = new(StringComparer.OrdinalIgnoreCase)
    {
        "notepad", "notepad.exe",
        "calc", "calc.exe",
        "mspaint", "mspaint.exe",
        "explorer", "explorer.exe",
        "taskmgr", "taskmgr.exe",
        "snippingtool", "snippingtool.exe",
        "charmap", "charmap.exe",
        "control", "control.exe",
        "osk", "osk.exe",
        "magnify", "magnify.exe",
        "winver", "winver.exe"
    };

    private static readonly HashSet<string> L3LaunchTargets = new(StringComparer.OrdinalIgnoreCase)
    {
        "1password", "1password.exe",
        "bitwarden", "bitwarden.exe",
        "keepass", "keepass.exe", "keepassxc", "keepassxc.exe",
        "lastpass", "lastpass.exe",
        "dashlane", "dashlane.exe",
        "keymgr", "keymgr.dll",
        "cuwatchdog", "cuwatchdog.exe"
    };

    public static LaunchResult ExecuteLaunch(LaunchRequest req)
    {
        var sw = Stopwatch.StartNew();
        if (KeyboardService.IsKillOrPauseActive(req.StateDir, out string kStatus, out string kDetail))
            return new LaunchResult(false, kStatus, 0, kDetail, Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        string target = (req.Target ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(target))
            return new LaunchResult(false, "INVALID_LAUNCH_TARGET", 0, "Target executable or URI cannot be empty.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        string combined = $"{target} {req.Args ?? string.Empty}";
        var profile = PolicyProfile.Current(req.StateDir);
        if (PolicyGuard.IsWatchdogTarget(combined))
            return new LaunchResult(false, "DENIED_L3", 0, "L3_WATCHDOG_PROTECTED: Cannot launch or tamper with CuWatchdog.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        string baseName = Path.GetFileName(target.Trim('"', '\''));
        if (L3LaunchTargets.Contains(baseName) || (!profile.EffectiveAllowL3 && PolicyGuard.IsL3SensitiveText(combined)))
            return new LaunchResult(false, "DENIED_L3", 0, $"L3_SENSITIVE_TARGET: Launch of '{target}' is denied.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        bool isHttpOrSettingsUri =
            target.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
            target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            target.StartsWith("ms-settings:", StringComparison.OrdinalIgnoreCase);

        if (!profile.EffectiveAllowL2 && !SafeGuiLaunchTargets.Contains(baseName) && !isHttpOrSettingsUri && !req.Approved)
        {
            return new LaunchResult(false, "HALTED_L2_CONFIRM_REQUIRED", 0,
                $"L2_LAUNCH_CONFIRM: Launching '{target}' outside the safe GUI allowlist in strict mode requires explicit approval.",
                Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = target,
                Arguments = req.Args ?? string.Empty,
                UseShellExecute = true
            };
            if (!string.IsNullOrWhiteSpace(req.WorkingDir))
                psi.WorkingDirectory = req.WorkingDir;
            using var proc = Process.Start(psi);
            int pid = 0;
            try { if (proc != null) pid = proc.Id; } catch { }
            return new LaunchResult(true, "LAUNCHED", pid, $"Launched '{target}'.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }
        catch (Exception ex)
        {
            return new LaunchResult(false, "LAUNCH_FAILED", 0, ex.Message, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }
    }

    private static bool IsKillSwitchActive(string stateDir)
    {
        return File.Exists(Path.Combine(stateDir, "KILL_SWITCH"));
    }

    private static string ComputeHmac(byte[] key, string message)
    {
        using var hmac = new HMACSHA256(key);
        byte[] sig = hmac.ComputeHash(Encoding.UTF8.GetBytes(message));
        return Convert.ToHexString(sig).ToLowerInvariant();
    }

    private static string ComputeSha256Hex(string input)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static void AppendDaemonAudit(string stateDir, string command, string status, string detail)
    {
        try
        {
            Directory.CreateDirectory(stateDir);
            string auditPath = Path.Combine(stateDir, "daemon_audit.jsonl");
            lock (s_auditLock)
            {
                if (s_lastAuditHash == new string('0', 64) && File.Exists(auditPath))
                {
                    string? lastLine = File.ReadLines(auditPath, Encoding.UTF8).LastOrDefault(l => !string.IsNullOrWhiteSpace(l));
                    if (!string.IsNullOrWhiteSpace(lastLine))
                    {
                        using var doc = JsonDocument.Parse(lastLine);
                        if (doc.RootElement.TryGetProperty("hash", out var hProp) && hProp.GetString() is string prev)
                            s_lastAuditHash = prev;
                    }
                }
                long tsMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                string canonical = $"{s_lastAuditHash}|{tsMs}|{command}|{status}|{detail}";
                string entryHash = ComputeSha256Hex(canonical);
                string line = JsonSerializer.Serialize(new
                {
                    tsMs,
                    command,
                    status,
                    detail,
                    prevHash = s_lastAuditHash,
                    hash = entryHash
                }, JsonOpts);
                File.AppendAllText(auditPath, line + "\n", Utf8NoBom);
                s_lastAuditHash = entryHash;
            }
        }
        catch
        {
            // Do not crash daemon loop on transient audit IO failures.
        }
    }

    private static byte[] EnsureSessionKey(string stateDir)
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

    private static bool ValidateEnvelope(byte[] key, IpcEnvelope? env, out string errorCode)
    {
        if (env == null ||
            string.IsNullOrWhiteSpace(env.Id) ||
            string.IsNullOrWhiteSpace(env.Command) ||
            env.PayloadJson == null ||
            string.IsNullOrWhiteSpace(env.Nonce) ||
            string.IsNullOrWhiteSpace(env.Hmac))
        {
            errorCode = "HMAC_VERIFICATION_FAILED";
            return false;
        }

        string canonical = env.TsMs.HasValue
            ? $"{env.Id}|{env.Command}|{env.PayloadJson}|{env.Nonce}|{env.TsMs.Value}"
            : $"{env.Id}|{env.Command}|{env.PayloadJson}|{env.Nonce}";
        string expected = ComputeHmac(key, canonical);
        byte[] expectedBytes = Encoding.UTF8.GetBytes(expected);
        byte[] actualBytes = Encoding.UTF8.GetBytes(env.Hmac.Trim().ToLowerInvariant());
        if (expectedBytes.Length != actualBytes.Length || !CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
        {
            errorCode = "HMAC_VERIFICATION_FAILED";
            return false;
        }

        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (env.TsMs.HasValue && Math.Abs(nowMs - env.TsMs.Value) > 30_000)
        {
            errorCode = "STALE_TIMESTAMP";
            return false;
        }

        lock (s_nonceLock)
        {
            if (s_seenNonces.Count > 4096)
            {
                var expired = s_seenNonces.Where(kv => nowMs - kv.Value > 120_000).Select(kv => kv.Key).ToList();
                foreach (string k in expired)
                    s_seenNonces.Remove(k);
                if (s_seenNonces.Count > 4096)
                {
                    foreach (string k in s_seenNonces.OrderBy(kv => kv.Value).Take(s_seenNonces.Count - 2048).Select(kv => kv.Key).ToList())
                        s_seenNonces.Remove(k);
                }
            }

            string idNonceKey = $"{env.Id}:{env.Nonce}";
            if (s_seenNonces.ContainsKey(env.Nonce) || s_seenNonces.ContainsKey(idNonceKey))
            {
                errorCode = "REPLAY_DETECTED";
                return false;
            }
            s_seenNonces[env.Nonce] = nowMs;
            s_seenNonces[idNonceKey] = nowMs;
        }

        errorCode = "OK";
        return true;
    }

    private static IpcResponse Dispatch(IpcEnvelope env, string stateDir)
    {
        try
        {
            switch (env.Command)
            {
                case "ping":
                {
                    int myRid = Win32Native.GetCurrentIntegrityRid();
                    var profile = PolicyProfile.Current(stateDir);
                    return new IpcResponse(env.Id, true, JsonSerializer.Serialize(new
                    {
                        ok = true,
                        pid = Environment.ProcessId,
                        integrityLevel = Win32Native.IntegrityRidToName(myRid),
                        isElevated = myRid >= 0x3000,
                        policyProfile = profile.Mode,
                        supervisedByWatchdog = s_supervisedByWatchdog
                    }, JsonOpts));
                }

                case "list-windows":
                {
                    bool includeShell = false;
                    if (!string.IsNullOrWhiteSpace(env.PayloadJson))
                    {
                        using var doc = JsonDocument.Parse(env.PayloadJson);
                        includeShell = doc.RootElement.TryGetProperty("includeShell", out var incProp) && incProp.GetBoolean();
                    }
                    var wins = PipSessionService.FilterWindows(stateDir, UiaService.ListTopWindows(includeShell));
                    return new IpcResponse(env.Id, true, JsonSerializer.Serialize(wins, JsonOpts));
                }

                case "snapshot":
                {
                    using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(env.PayloadJson) ? "{}" : env.PayloadJson);
                    string? hwnd = doc.RootElement.TryGetProperty("hwnd", out var hProp) ? hProp.GetString() : null;
                    string? app = doc.RootElement.TryGetProperty("app", out var aProp) ? aProp.GetString() : null;
                    string scope = doc.RootElement.TryGetProperty("scope", out var sProp) ? (sProp.GetString() ?? "content") : "content";
                    bool uncached = doc.RootElement.TryGetProperty("uncached", out var uProp) && uProp.GetBoolean();
                    var el = UiaService.ResolveWindow(hwnd, app);
                    if (el == null)
                        return new IpcResponse(env.Id, false, "{}", "No matching visible window found.");
                    var winCheck = UiaService.BuildWindowDto(el);
                    if (!PipSessionService.ValidateWindowAccess(stateDir, UiaService.ParseHwnd(winCheck.Hwnd), winCheck.Pid, out string pipStatus, out string pipDetail))
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(new { ok = false, status = pipStatus, error = pipDetail }, JsonOpts), pipDetail);
                    var snap = uncached ? UiaService.ScanWindowUncached(el, 250) : UiaService.ScanWindowCached(el, 250, scope);
                    return new IpcResponse(env.Id, true, JsonSerializer.Serialize(snap, JsonOpts));
                }

                case "act":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ActionResult(false, "KILLED_BY_USER", "", "", 0.0, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, "act", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<ActionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid ActionRequest payload.");
                    // Unconditionally enforce the daemon's own stateDir so requests cannot spoof it.
                    var reqWithState = req with { StateDir = stateDir };
                    var res = UiaService.ExecuteAtomic(reqWithState);
                    AppendDaemonAudit(stateDir, "act", res.Status, $"{req.Hwnd}:{req.Action}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "key_act":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ActionResult(false, "KILLED_BY_USER", "", "", 0.0, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, "key_act", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<KeyActionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid KeyActionRequest payload.");
                    var reqWithState = req with { StateDir = stateDir };
                    var res = KeyboardService.ExecuteKeyAction(reqWithState);
                    AppendDaemonAudit(stateDir, "key_act", res.Status, $"{req.Hwnd}:{req.Mode}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "mouse_act":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ActionResult(false, "KILLED_BY_USER", "", "", 0.0, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, "mouse_act", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<MouseActionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid MouseActionRequest payload.");
                    var reqWithState = req with { StateDir = stateDir };
                    var res = MouseService.ExecuteMouseAction(reqWithState);
                    AppendDaemonAudit(stateDir, "mouse_act", res.Status, $"{req.Action}:({req.X},{req.Y}):{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "launch":
                {
                    var req = JsonSerializer.Deserialize<LaunchRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid LaunchRequest payload.");
                    var res = ExecuteLaunch(req with { StateDir = stateDir });
                    AppendDaemonAudit(stateDir, "launch", res.Status, $"{req.Target}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "wait_for":
                {
                    using var doc = JsonDocument.Parse(env.PayloadJson);
                    string hwndHex = doc.RootElement.GetProperty("hwnd").GetString() ?? "";
                    var pred = JsonSerializer.Deserialize<WaitForPredicate>(doc.RootElement.GetProperty("predicate").GetRawText(), JsonOpts)
                        ?? new WaitForPredicate();
                    var res = UiaService.WaitForCondition(UiaService.ParseHwnd(hwndHex), pred);
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "capture":
                case "vision_scan":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedCap = new CaptureResultDto(false, "KILLED_BY_USER", null, "None", false, 0, 0, null, "", new List<DetectedBoxDto>(), 0.0, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, env.Command, killedCap.Status, killedCap.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedCap, JsonOpts), killedCap.Detail);
                    }
                    var req = string.IsNullOrWhiteSpace(env.PayloadJson)
                        ? new CaptureRequest()
                        : (JsonSerializer.Deserialize<CaptureRequest>(env.PayloadJson, JsonOpts) ?? new CaptureRequest());
                    var reqWithState = env.Command == "vision_scan"
                        ? req with { StateDir = stateDir, IncludeOcr = true, DetectBoxes = true }
                        : req with { StateDir = stateDir };
                    var capRes = CaptureService.CaptureWindow(reqWithState);
                    AppendDaemonAudit(stateDir, env.Command, capRes.Status, $"{capRes.Window?.Hwnd ?? req.Hwnd ?? ""}:{capRes.CaptureBackend}:{capRes.Detail ?? ""}");
                    return new IpcResponse(env.Id, capRes.Ok, JsonSerializer.Serialize(capRes, JsonOpts), capRes.Detail);
                }

                case "vision_act":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ActionResult(false, "KILLED_BY_USER", "", "", 0.0, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, "vision_act", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<VisionActionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid VisionActionRequest payload.");
                    var reqWithState = req with { StateDir = stateDir };
                    var res = CaptureService.ExecuteVisionAtomic(reqWithState);
                    AppendDaemonAudit(stateDir, "vision_act", res.Status, $"{req.Hwnd}:{req.Action}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "replay_step":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ReplayStepResult(false, "KILLED_BY_USER", "none", false, 0.0, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, "replay_step", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<ReplayStepRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid ReplayStepRequest payload.");
                    var reqWithState = req with { StateDir = stateDir };
                    var res = SkillReplayService.ExecuteReplayStep(reqWithState);
                    AppendDaemonAudit(stateDir, "replay_step", res.Status, $"{req.Hwnd}:{req.Action}:{req.Locator.AutomationId}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "verify_postcondition":
                {
                    var req = JsonSerializer.Deserialize<VerifyPostconditionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null || req.Postcondition == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid VerifyPostconditionRequest payload.");
                    var (passed, detail) = SkillReplayService.VerifyPostcondition(UiaService.ParseHwnd(req.Hwnd), req.Postcondition, req.PreHash);
                    string payloadOut = JsonSerializer.Serialize(new { ok = passed, status = passed ? "OK" : "POSTCONDITION_FAILED", postconditionPassed = passed, detail }, JsonOpts);
                    return new IpcResponse(env.Id, passed, payloadOut, passed ? null : detail);
                }

                case "pip":
                {
                    var req = JsonSerializer.Deserialize<PipCommandRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid PipCommandRequest payload.");
                    string act = (req.Action ?? string.Empty).Trim().ToLowerInvariant();
                    if (IsKillSwitchActive(stateDir) && act is "start" or "attach" or "launch")
                    {
                        var killedPip = new PipCommandResult(false, "KILLED_BY_USER", null, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, "pip", killedPip.Status, killedPip.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedPip, JsonOpts), killedPip.Detail);
                    }
                    var res = PipSessionService.ExecuteCommand(req with { StateDir = stateDir });
                    AppendDaemonAudit(stateDir, $"pip:{act}", res.Status, res.Detail ?? "");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                default:
                    return new IpcResponse(env.Id, false, "{}", $"Unknown command: {env.Command}");
            }
        }
        catch (Exception ex)
        {
            return new IpcResponse(env.Id, false, "{}", ex.Message);
        }
    }

    private static void StartStandaloneOneWayKillHotkey(string stateDir, CancellationToken token)
    {
        var t = new Thread(() =>
        {
            bool registered = Win32Native.RegisterHotKey(IntPtr.Zero, 1, Win32Native.MOD_WIN | Win32Native.MOD_ALT, Win32Native.VK_K);
            try
            {
                while (!token.IsCancellationRequested)
                {
                    if (registered && Win32Native.PeekMessage(out var msg, IntPtr.Zero, Win32Native.WM_HOTKEY, Win32Native.WM_HOTKEY, 1))
                    {
                        if (msg.message == Win32Native.WM_HOTKEY)
                        {
                            // One-Way Latch only: repeated presses NEVER toggle back off.
                            string killPath = Path.Combine(stateDir, "KILL_SWITCH");
                            string payload = JsonSerializer.Serialize(new
                            {
                                source = "daemon_hotkey",
                                reason = "HOTKEY_WIN_ALT_K",
                                timestampUtc = DateTime.UtcNow.ToString("O")
                            }, JsonOpts);
                            File.WriteAllText(killPath, payload, Utf8NoBom);
                            AppendDaemonAudit(stateDir, "kill_hotkey", "KILL_SWITCH_ACTIVE", "Win+Alt+K one-way latched");
                            Console.Error.WriteLine("[CuEngine] Standalone One-Way Kill-Switch Win+Alt+K triggered!");
                        }
                    }
                    Thread.Sleep(50);
                }
            }
            finally
            {
                if (registered)
                    Win32Native.UnregisterHotKey(IntPtr.Zero, 1);
            }
        })
        {
            IsBackground = true
        };
        t.Start();
    }

    private static IpcResponse ProcessValidatedEnvelope(byte[] key, string stateDir, IpcEnvelope? env, string fallbackId)
    {
        if (!ValidateEnvelope(key, env, out string errCode))
        {
            AppendDaemonAudit(stateDir, env?.Command ?? "unknown", errCode, fallbackId);
            return new IpcResponse(env?.Id ?? fallbackId, false, "{}", errCode);
        }
        return Dispatch(env!, stateDir);
    }

    private static void StartNamedPipeLoop(string pipeName, byte[] key, string stateDir, IntPtr initialPipe, CancellationToken token)
    {
        string fullPipePath = $@"\\.\pipe\{pipeName}";
        var t = new Thread(() =>
        {
            IntPtr nextHandle = initialPipe;
            while (!token.IsCancellationRequested)
            {
                NamedPipeServerStream? server = null;
                try
                {
                    IntPtr hPipe = nextHandle;
                    nextHandle = Win32Native.INVALID_HANDLE_VALUE;
                    if (hPipe == Win32Native.INVALID_HANDLE_VALUE)
                    {
                        hPipe = Win32Native.CreateLowIntegrityNamedPipeHandle(fullPipePath, out _, out _, firstInstance: false);
                    }
                    if (hPipe != Win32Native.INVALID_HANDLE_VALUE)
                    {
                        var safeHandle = new SafePipeHandle(hPipe, ownsHandle: true);
                        server = new NamedPipeServerStream(PipeDirection.InOut, isAsync: false, isConnected: false, safeHandle);
                    }
                    else
                    {
                        server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 4, PipeTransmissionMode.Message, PipeOptions.None);
                    }

                    server.WaitForConnection();
                    // Pre-create next listening handle before closing this connection so clients do not hit ERROR_FILE_NOT_FOUND.
                    nextHandle = Win32Native.CreateLowIntegrityNamedPipeHandle(fullPipePath, out _, out _, firstInstance: false);
                    using var reader = new StreamReader(server, Utf8NoBom, leaveOpen: true);
                    using var writer = new StreamWriter(server, Utf8NoBom, leaveOpen: true) { AutoFlush = true };
                    string? line = reader.ReadLine();
                    if (!string.IsNullOrWhiteSpace(line))
                    {
                        var env = JsonSerializer.Deserialize<IpcEnvelope>(line, JsonOpts);
                        IpcResponse resp = ProcessValidatedEnvelope(key, stateDir, env, "");
                        writer.WriteLine(JsonSerializer.Serialize(resp, JsonOpts));
                    }
                }
                catch
                {
                    Thread.Sleep(100);
                }
                finally
                {
                    server?.Dispose();
                }
            }
            if (nextHandle != Win32Native.INVALID_HANDLE_VALUE)
                Win32Native.CloseHandle(nextHandle);
        })
        {
            IsBackground = true
        };
        t.Start();
    }

    public static int Run(string stateDir, bool supervisedByWatchdog = false)
    {
        s_supervisedByWatchdog = supervisedByWatchdog;
        byte[] key = EnsureSessionKey(stateDir);
        string reqDir = Path.Combine(stateDir, "ipc", "requests");
        string respDir = Path.Combine(stateDir, "ipc", "responses");
        Directory.CreateDirectory(reqDir);
        Directory.CreateDirectory(respDir);

        string pipeName = $"cu_daemon_{Environment.UserName}";
        string fullPipePath = $@"\\.\pipe\{pipeName}";
        IntPtr initialPipe = Win32Native.CreateLowIntegrityNamedPipeHandle(fullPipePath, out string? pipeDiag, out int pipeErr, firstInstance: true);
        if (initialPipe == Win32Native.INVALID_HANDLE_VALUE && pipeErr == 5)
        {
            Console.Error.WriteLine($"PIPE_SQUATTING_DETECTED: {pipeDiag}");
            return 4;
        }

        File.WriteAllText(Path.Combine(stateDir, "daemon.pid"), Environment.ProcessId.ToString());
        string heartbeatPath = Path.Combine(stateDir, "daemon.heartbeat");
        File.WriteAllText(heartbeatPath, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(), Utf8NoBom);

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        if (!supervisedByWatchdog)
        {
            StartStandaloneOneWayKillHotkey(stateDir, cts.Token);
        }
        StartNamedPipeLoop(pipeName, key, stateDir, initialPipe, cts.Token);
        OcrWorkerService.WarmUpAsync();

        Console.WriteLine(JsonSerializer.Serialize(new
        {
            status = "DAEMON_READY",
            pid = Environment.ProcessId,
            pipe = fullPipePath,
            ipcQueue = reqDir,
            supervisedByWatchdog,
            killHotkey = supervisedByWatchdog ? "ManagedByWatchdog" : "Win+Alt+K"
        }, JsonOpts));

        long lastHeartbeatMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        try
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                    if (nowMs - lastHeartbeatMs >= 900)
                    {
                        string hbTmp = heartbeatPath + ".tmp";
                        File.WriteAllText(hbTmp, nowMs.ToString(), Utf8NoBom);
                        File.Move(hbTmp, heartbeatPath, overwrite: true);
                        lastHeartbeatMs = nowMs;
                    }

                    var files = Directory.GetFiles(reqDir, "*.json").OrderBy(f => f, StringComparer.Ordinal).ToArray();
                    foreach (var file in files)
                    {
                        string raw;
                        try
                        {
                            raw = File.ReadAllText(file, Encoding.UTF8);
                            File.Delete(file);
                        }
                        catch
                        {
                            continue;
                        }

                        var env = JsonSerializer.Deserialize<IpcEnvelope>(raw, JsonOpts);
                        IpcResponse resp = ProcessValidatedEnvelope(key, stateDir, env, Path.GetFileNameWithoutExtension(file));

                        string outPath = Path.Combine(respDir, $"{resp.Id}.json");
                        string tmpPath = outPath + ".tmp";
                        File.WriteAllText(tmpPath, JsonSerializer.Serialize(resp, JsonOpts), Utf8NoBom);
                        File.Move(tmpPath, outPath, overwrite: true);
                    }
                }
                catch
                {
                    // Keep daemon alive across transient IO errors.
                }
                Thread.Sleep(25);
            }
        }
        finally
        {
            OcrWorkerService.Shutdown();
        }

        return 0;
    }
}
