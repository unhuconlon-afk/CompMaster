using System.IO;
using System.Text.Json;

namespace CuEngine;

internal sealed record WatchdogPolicySettings(
    List<string>? Hotkeys = null,
    bool CornerPanicEnabled = true,
    int CornerHoldMs = 350,
    bool TripleEscEnabled = true,
    int TripleEscWindowMs = 600,
    int HeartbeatTimeoutMs = 5000
);

internal sealed record PolicyProfileConfig(
    string Mode = "strict",
    bool? AllowL2WithoutApproval = null,
    bool? AllowL3Targets = null,
    bool? AllowUnrestrictedTier0 = null,
    bool? AllowAllBrowserTabs = null,
    WatchdogPolicySettings? Watchdog = null,
    string? ExpiresAtUtc = null,
    long? BootSessionMs = null,
    bool RevertOnReboot = true
)
{
    public bool IsTurbo => string.Equals(Mode, "turbo", StringComparison.OrdinalIgnoreCase);
    public bool IsUnrestricted => string.Equals(Mode, "unrestricted", StringComparison.OrdinalIgnoreCase);
    public bool EffectiveAllowL2 => AllowL2WithoutApproval ?? (IsTurbo || IsUnrestricted);
    public bool EffectiveAllowL3 => AllowL3Targets ?? IsUnrestricted;
    public bool EffectiveAllowUnrestrictedTier0 => AllowUnrestrictedTier0 ?? IsUnrestricted;
    public bool EffectiveAllowAllBrowserTabs => AllowAllBrowserTabs ?? false;
}

internal static class PolicyProfile
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private static readonly PolicyProfileConfig DefaultStrict = new(Mode: "strict");
    private static readonly object s_cacheLock = new();
    private static string? s_cachedKey;
    private static DateTime s_cachedAtUtc = DateTime.MinValue;
    private static DateTime s_cachedFileMtime = DateTime.MinValue;
    private static PolicyProfileConfig s_cachedProfile = DefaultStrict;

    public static string SystemProfilePath
    {
        get
        {
            string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(progData))
                progData = @"C:\ProgramData";
            return Path.Combine(progData, "LocalComputerUse", "policy_profile.json");
        }
    }

    public static PolicyProfileConfig Current(string? stateDir = null)
    {
        try
        {
            string? resolvedPath = null;

            // 1. System-wide Admin-protected profile takes highest precedence
            string sysPath = SystemProfilePath;
            if (File.Exists(sysPath))
            {
                resolvedPath = sysPath;
            }
            else
            {
                // 2. Explicit dev/test env override when not locked by ProgramData
                string? envMode = Environment.GetEnvironmentVariable("CU_POLICY_PROFILE");
                if (!string.IsNullOrWhiteSpace(envMode))
                {
                    string m = envMode.Trim().ToLowerInvariant();
                    if (m is "strict" or "turbo" or "unrestricted")
                        return new PolicyProfileConfig(Mode: m);
                }

                // 3. StateDir-scoped policy_profile.json
                if (!string.IsNullOrWhiteSpace(stateDir))
                {
                    string localPath = Path.Combine(stateDir, "policy_profile.json");
                    if (File.Exists(localPath))
                        resolvedPath = localPath;
                }
            }

            if (resolvedPath == null)
                return DefaultStrict;

            DateTime now = DateTime.UtcNow;
            DateTime mtime = File.GetLastWriteTimeUtc(resolvedPath);
            lock (s_cacheLock)
            {
                if (s_cachedKey == resolvedPath &&
                    s_cachedFileMtime == mtime &&
                    (now - s_cachedAtUtc).TotalMilliseconds < 500)
                {
                    return s_cachedProfile;
                }
            }

            string raw = File.ReadAllText(resolvedPath);
            var parsed = JsonSerializer.Deserialize<PolicyProfileConfig>(raw, JsonOpts) ?? DefaultStrict;
            string lowMode = (parsed.Mode ?? "strict").Trim().ToLowerInvariant();
            string normMode = lowMode switch
            {
                "unrestricted" => "unrestricted",
                "turbo" => "turbo",
                _ => "strict"
            };
            var finalProfile = parsed with { Mode = normMode };

            if (finalProfile.IsUnrestricted)
            {
                bool expired = false;
                if (!string.IsNullOrWhiteSpace(finalProfile.ExpiresAtUtc) &&
                    DateTime.TryParse(finalProfile.ExpiresAtUtc, null, System.Globalization.DateTimeStyles.RoundtripKind, out DateTime expUtc))
                {
                    if (now >= expUtc.ToUniversalTime())
                        expired = true;
                }
                if (!expired && finalProfile.RevertOnReboot && finalProfile.BootSessionMs.HasValue)
                {
                    long currentBootMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - Environment.TickCount64;
                    if (Math.Abs(currentBootMs - finalProfile.BootSessionMs.Value) > 120_000)
                        expired = true;
                }
                if (expired)
                    finalProfile = DefaultStrict;
            }

            lock (s_cacheLock)
            {
                s_cachedKey = resolvedPath;
                s_cachedFileMtime = mtime;
                s_cachedAtUtc = now;
                s_cachedProfile = finalProfile;
            }
            return finalProfile;
        }
        catch
        {
            return DefaultStrict;
        }
    }
}
