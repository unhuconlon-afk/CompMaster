using System.Globalization;
using System.IO;
using System.Text.Json;

namespace CuEngine;

internal static class Program
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = false
    };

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

    [MTAThread]
    public static int Main(string[] args)
    {
        Win32Native.EnablePerMonitorDpiV2();
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: CuEngine <list-windows|snapshot|act|key-act|mouse-act|launch|vision-act|capture|wait-for|replay-step|verify-postcondition|pip|daemon|bench-phase0|selftest-e2e|selftest-keyboard|selftest-mouse>");
            return 1;
        }

        string cmd = args[0].ToLowerInvariant();
        switch (cmd)
        {
            case "list-windows":
            {
                bool includeShell = HasFlag(args, "--include-shell");
                var wins = UiaService.ListTopWindows(includeShell);
                Console.WriteLine(JsonSerializer.Serialize(wins, JsonOpts));
                return 0;
            }

            case "snapshot":
            {
                string? hwnd = GetArg(args, "--hwnd");
                string? app = GetArg(args, "--app");
                string scope = GetArg(args, "--scope") ?? "content";
                bool uncached = HasFlag(args, "--uncached");
                var el = UiaService.ResolveWindow(hwnd, app);
                if (el == null)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new { error = "No visible matching window found (if running in isolated sandbox, start scripts/start_daemon.cmd on desktop)." }, JsonOpts));
                    return 2;
                }
                var snap = uncached ? UiaService.ScanWindowUncached(el, 250) : UiaService.ScanWindowCached(el, 250, scope);
                Console.WriteLine(JsonSerializer.Serialize(snap, JsonOpts));
                return 0;
            }

            case "act":
            {
                string? reqArg = GetArg(args, "--request-json");
                if (string.IsNullOrWhiteSpace(reqArg))
                {
                    Console.Error.WriteLine("Missing --request-json");
                    return 1;
                }
                string rawJson = File.Exists(reqArg) ? File.ReadAllText(reqArg) : reqArg;
                var req = JsonSerializer.Deserialize<ActionRequest>(rawJson, JsonOpts);
                if (req == null)
                {
                    Console.Error.WriteLine("Invalid ActionRequest JSON.");
                    return 1;
                }
                var res = UiaService.ExecuteAtomic(req);
                Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                return res.Ok ? 0 : 3;
            }

            case "key-act":
            {
                string? reqArg = GetArg(args, "--request-json");
                if (string.IsNullOrWhiteSpace(reqArg))
                {
                    Console.Error.WriteLine("Missing --request-json");
                    return 1;
                }
                string rawJson = File.Exists(reqArg) ? File.ReadAllText(reqArg) : reqArg;
                var req = JsonSerializer.Deserialize<KeyActionRequest>(rawJson, JsonOpts);
                if (req == null)
                {
                    Console.Error.WriteLine("Invalid KeyActionRequest JSON.");
                    return 1;
                }
                var res = KeyboardService.ExecuteKeyAction(req);
                Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                return res.Ok ? 0 : 3;
            }

            case "mouse-act":
            {
                string? reqArg = GetArg(args, "--request-json");
                if (string.IsNullOrWhiteSpace(reqArg))
                {
                    Console.Error.WriteLine("Missing --request-json");
                    return 1;
                }
                string rawJson = File.Exists(reqArg) ? File.ReadAllText(reqArg) : reqArg;
                var req = JsonSerializer.Deserialize<MouseActionRequest>(rawJson, JsonOpts);
                if (req == null)
                {
                    Console.Error.WriteLine("Invalid MouseActionRequest JSON.");
                    return 1;
                }
                var res = MouseService.ExecuteMouseAction(req);
                Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                return res.Ok ? 0 : 3;
            }

            case "launch":
            {
                string? reqArg = GetArg(args, "--request-json");
                if (string.IsNullOrWhiteSpace(reqArg))
                {
                    Console.Error.WriteLine("Missing --request-json");
                    return 1;
                }
                string rawJson = File.Exists(reqArg) ? File.ReadAllText(reqArg) : reqArg;
                var req = JsonSerializer.Deserialize<LaunchRequest>(rawJson, JsonOpts);
                if (req == null)
                {
                    Console.Error.WriteLine("Invalid LaunchRequest JSON.");
                    return 1;
                }
                var res = DaemonServer.ExecuteLaunch(req);
                Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                return res.Ok ? 0 : 3;
            }

            case "wait-for":
            {
                string? hwnd = GetArg(args, "--hwnd");
                string? predArg = GetArg(args, "--predicate-json");
                if (string.IsNullOrWhiteSpace(hwnd) || string.IsNullOrWhiteSpace(predArg))
                {
                    Console.Error.WriteLine("Missing --hwnd or --predicate-json");
                    return 1;
                }
                string rawJson = File.Exists(predArg) ? File.ReadAllText(predArg) : predArg;
                var pred = JsonSerializer.Deserialize<WaitForPredicate>(rawJson, JsonOpts) ?? new WaitForPredicate();
                var res = UiaService.WaitForCondition(UiaService.ParseHwnd(hwnd), pred);
                Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                return res.Ok ? 0 : 4;
            }

            case "capture":
            {
                string? hwnd = GetArg(args, "--hwnd");
                string? app = GetArg(args, "--app");
                string? outPath = GetArg(args, "--out");
                string? cropArg = GetArg(args, "--crop");
                string? stateDir = GetArg(args, "--state-dir");
                int pad = int.TryParse(GetArg(args, "--pad"), out int pVal) ? pVal : 0;
                int maxDim = int.TryParse(GetArg(args, "--max-dim"), out int mVal) ? mVal : 0;
                bool detectBoxes = !HasFlag(args, "--no-boxes");
                bool includeOcr = HasFlag(args, "--include-ocr");

                RectDto? cropRect = null;
                if (!string.IsNullOrWhiteSpace(cropArg))
                {
                    var parts = cropArg.Split(',', StringSplitOptions.TrimEntries);
                    if (parts.Length != 4 ||
                        !double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out double cx) ||
                        !double.TryParse(parts[1], NumberStyles.Float, CultureInfo.InvariantCulture, out double cy) ||
                        !double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out double cw) ||
                        !double.TryParse(parts[3], NumberStyles.Float, CultureInfo.InvariantCulture, out double ch))
                    {
                        Console.Error.WriteLine("Invalid --crop format (expected x,y,w,h).");
                        return 1;
                    }
                    cropRect = new RectDto(cx, cy, cw, ch);
                }

                var capReq = new CaptureRequest(hwnd, app, outPath, cropRect, pad, maxDim, detectBoxes, stateDir, includeOcr);
                var capRes = CaptureService.CaptureWindow(capReq);
                Console.WriteLine(JsonSerializer.Serialize(capRes, JsonOpts));
                OcrWorkerService.Shutdown();
                return capRes.Ok ? 0 : 3;
            }

            case "vision-act":
            {
                string? reqArg = GetArg(args, "--request-json");
                if (string.IsNullOrWhiteSpace(reqArg))
                {
                    Console.Error.WriteLine("Missing --request-json");
                    return 1;
                }
                string rawJson = File.Exists(reqArg) ? File.ReadAllText(reqArg) : reqArg;
                var req = JsonSerializer.Deserialize<VisionActionRequest>(rawJson, JsonOpts);
                if (req == null)
                {
                    Console.Error.WriteLine("Invalid VisionActionRequest JSON.");
                    return 1;
                }
                var res = CaptureService.ExecuteVisionAtomic(req);
                Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                OcrWorkerService.Shutdown();
                return res.Ok ? 0 : 3;
            }

            case "replay-step":
            {
                string? reqArg = GetArg(args, "--request-json");
                if (string.IsNullOrWhiteSpace(reqArg))
                {
                    Console.Error.WriteLine("Missing --request-json");
                    return 1;
                }
                string rawJson = File.Exists(reqArg) ? File.ReadAllText(reqArg) : reqArg;
                var req = JsonSerializer.Deserialize<ReplayStepRequest>(rawJson, JsonOpts);
                if (req == null)
                {
                    Console.Error.WriteLine("Invalid ReplayStepRequest JSON.");
                    return 1;
                }
                var res = SkillReplayService.ExecuteReplayStep(req);
                Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                return res.Ok ? 0 : 3;
            }

            case "verify-postcondition":
            {
                string? reqArg = GetArg(args, "--request-json");
                if (string.IsNullOrWhiteSpace(reqArg))
                {
                    Console.Error.WriteLine("Missing --request-json");
                    return 1;
                }
                string rawJson = File.Exists(reqArg) ? File.ReadAllText(reqArg) : reqArg;
                var req = JsonSerializer.Deserialize<VerifyPostconditionRequest>(rawJson, JsonOpts);
                if (req == null || req.Postcondition == null)
                {
                    Console.Error.WriteLine("Invalid VerifyPostconditionRequest JSON.");
                    return 1;
                }
                var (passed, detail) = SkillReplayService.VerifyPostcondition(UiaService.ParseHwnd(req.Hwnd), req.Postcondition, req.PreHash);
                Console.WriteLine(JsonSerializer.Serialize(new { ok = passed, status = passed ? "OK" : "POSTCONDITION_FAILED", postconditionPassed = passed, detail }, JsonOpts));
                return passed ? 0 : 3;
            }

            case "pip":
            {
                string? reqArg = GetArg(args, "--request-json");
                if (string.IsNullOrWhiteSpace(reqArg))
                {
                    Console.Error.WriteLine("Missing --request-json");
                    return 1;
                }
                string rawJson = File.Exists(reqArg) ? File.ReadAllText(reqArg) : reqArg;
                var req = JsonSerializer.Deserialize<PipCommandRequest>(rawJson, JsonOpts);
                if (req == null)
                {
                    Console.Error.WriteLine("Invalid PipCommandRequest JSON.");
                    return 1;
                }
                var res = PipSessionService.ExecuteCommand(req);
                Console.WriteLine(JsonSerializer.Serialize(res, JsonOpts));
                return res.Ok ? 0 : 3;
            }

            case "daemon":
            {
                string stateDir = GetArg(args, "--state-dir") ?? Path.Combine(Directory.GetCurrentDirectory(), ".cu_state");
                bool supervised = HasFlag(args, "--supervised-by-watchdog");
                return DaemonServer.Run(stateDir, supervised);
            }

            case "bench-phase0":
            {
                int nodes = int.TryParse(GetArg(args, "--nodes"), out int n) ? n : 220;
                int iters = int.TryParse(GetArg(args, "--iterations"), out int it) ? it : 25;
                return WpfTestBench.RunPhase0Benchmark(nodes, iters);
            }

            case "selftest-e2e":
            {
                return WpfTestBench.RunSelfTestE2e();
            }

            case "selftest-keyboard":
            {
                var report = KeyboardService.RunHardwareStructSelfTest();
                Console.WriteLine(JsonSerializer.Serialize(report, JsonOpts));
                return 0;
            }

            case "selftest-mouse":
            {
                var report = MouseService.RunHardwareStructSelfTest();
                Console.WriteLine(JsonSerializer.Serialize(report, JsonOpts));
                return 0;
            }

            default:
                Console.Error.WriteLine($"Unknown subcommand: {cmd}");
                return 1;
        }
    }
}
