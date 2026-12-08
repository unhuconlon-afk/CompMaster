using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;

namespace CuTray;

internal static class Program
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    private static string? GetArg(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    private static bool HasFlag(string[] args, string flag) =>
        args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));

    [STAThread]
    public static int Main(string[] args)
    {
        if (HasFlag(args, "--self-check"))
        {
            Console.WriteLine("{\"ok\":true,\"component\":\"CuTray\",\"winForms\":true}");
            return 0;
        }

        string stateDir = GetArg(args, "--state-dir")
            ?? Environment.GetEnvironmentVariable("CU_STATE_DIR")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LocalComputerUse", "state");
        string? explicitUrl = GetArg(args, "--url");
        bool stayOpen = HasFlag(args, "--stay-open");

        Directory.CreateDirectory(stateDir);
        string mutexSuffix = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(stateDir).ToLowerInvariant())))[..12];
        using var mutex = new Mutex(true, $"Local\\CuTray_{mutexSuffix}", out bool createdNew);
        if (!createdNew)
            return 0;

        ApplicationConfiguration.Initialize();
        using var ctx = new TrayAppContext(stateDir, explicitUrl, stayOpen);
        Application.Run(ctx);
        return 0;
    }

    private sealed class TrayAppContext : ApplicationContext
    {
        private readonly string _stateDir;
        private readonly string? _explicitUrl;
        private readonly bool _stayOpen;
        private readonly NotifyIcon _notifyIcon;
        private readonly System.Windows.Forms.Timer _pollTimer;
        private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(2) };

        private readonly ToolStripMenuItem _headerItem;
        private readonly ToolStripMenuItem _openItem;
        private readonly ToolStripMenuItem _safeItem;
        private readonly ToolStripMenuItem _turboItem;
        private readonly ToolStripMenuItem _unresItem;
        private readonly ToolStripMenuItem _killToggleItem;

        private string _currentMode = "strict";
        private bool _isKilled;
        private int? _remainingSec;
        private string _lastVisualKey = "";
        private int _idleTicks;
        private IntPtr _currentHIcon = IntPtr.Zero;
        private Icon? _currentIcon;

        public TrayAppContext(string stateDir, string? explicitUrl, bool stayOpen)
        {
            _stateDir = stateDir;
            _explicitUrl = explicitUrl;
            _stayOpen = stayOpen;

            var menu = new ContextMenuStrip();
            _headerItem = new ToolStripMenuItem("Local-First Computer Use") { Enabled = false };
            _openItem = new ToolStripMenuItem("Mở Control Center (Dashboard)", null, (_, _) => OpenDashboard());
            _safeItem = new ToolStripMenuItem("Chế độ An Toàn (Safe)", null, async (_, _) => await PostModeAsync("strict"));
            _turboItem = new ToolStripMenuItem("Chế độ Turbo (Nhanh, vẫn khóa L3)", null, async (_, _) => await PostModeAsync("turbo"));
            _unresItem = new ToolStripMenuItem("Chế độ Toàn Quyền (30 phút)", null, async (_, _) => await PostModeAsync("unrestricted", 30));
            _killToggleItem = new ToolStripMenuItem("DỪNG KHẨN CẤP (Kill Switch)", null, async (_, _) => await ToggleKillAsync());
            var exitItem = new ToolStripMenuItem("Thoát icon khay hệ thống", null, (_, _) => ExitThread());

            menu.Items.Add(_headerItem);
            menu.Items.Add(_openItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(_safeItem);
            menu.Items.Add(_turboItem);
            menu.Items.Add(_unresItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(_killToggleItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(exitItem);

            _notifyIcon = new NotifyIcon
            {
                Visible = true,
                ContextMenuStrip = menu,
                Text = "Local-First Computer Use — An Toàn"
            };
            _notifyIcon.MouseClick += (_, e) =>
            {
                if (e.Button == MouseButtons.Left)
                    OpenDashboard();
            };

            RefreshState();
            _pollTimer = new System.Windows.Forms.Timer { Interval = 1500 };
            _pollTimer.Tick += (_, _) => RefreshState();
            _pollTimer.Start();
        }

        private (string? Url, string? Csrf) ReadControlCenterMeta()
        {
            try
            {
                string infoPath = Path.Combine(_stateDir, "control_center.json");
                if (File.Exists(infoPath))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(infoPath));
                    string? url = doc.RootElement.TryGetProperty("url", out var u) ? u.GetString() : null;
                    string? csrf = doc.RootElement.TryGetProperty("csrfToken", out var c) ? c.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(url))
                        return (url.TrimEnd('/'), csrf);
                }
            }
            catch { }
            return (_explicitUrl?.TrimEnd('/'), null);
        }

        private void OpenDashboard()
        {
            var (url, _) = ReadControlCenterMeta();
            string target = !string.IsNullOrWhiteSpace(url)
                ? url
                : Path.Combine(_stateDir, "token_dashboard.html");
            try
            {
                Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
            }
            catch { }
        }

        private async Task PostModeAsync(string mode, int? autoRevertMin = null)
        {
            var (url, csrf) = ReadControlCenterMeta();
            if (!string.IsNullOrWhiteSpace(url) && !string.IsNullOrWhiteSpace(csrf))
            {
                try
                {
                    var payload = JsonSerializer.Serialize(new
                    {
                        mode,
                        autoRevertMinutes = autoRevertMin,
                        revertOnReboot = true
                    });
                    using var req = new HttpRequestMessage(HttpMethod.Post, $"{url}/api/mode")
                    {
                        Content = new StringContent(payload, Encoding.UTF8, "application/json")
                    };
                    req.Headers.Add("X-CU-CSRF", csrf);
                    await _http.SendAsync(req);
                    RefreshState();
                    return;
                }
                catch { }
            }

            // Direct file fallback if Control Center HTTP is momentarily unreachable
            try
            {
                string path = Path.Combine(_stateDir, "policy_profile.json");
                bool isTurbo = mode == "turbo";
                bool isUnres = mode == "unrestricted";
                long bootMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - Environment.TickCount64;
                string? exp = (isUnres && autoRevertMin is > 0)
                    ? DateTime.UtcNow.AddMinutes(autoRevertMin.Value).ToString("O")
                    : null;
                var obj = new Dictionary<string, object?>
                {
                    ["mode"] = mode,
                    ["allowL2WithoutApproval"] = isTurbo || isUnres,
                    ["allowL3Targets"] = isUnres,
                    ["allowUnrestrictedTier0"] = isUnres,
                    ["allowAllBrowserTabs"] = false,
                    ["revertOnReboot"] = true
                };
                if (isUnres)
                {
                    obj["bootSessionMs"] = bootMs;
                    if (exp != null) obj["expiresAtUtc"] = exp;
                }
                File.WriteAllText(path, JsonSerializer.Serialize(obj, new JsonSerializerOptions { WriteIndented = true }));
                RefreshState();
            }
            catch { }
        }

        private async Task ToggleKillAsync()
        {
            bool resume = _isKilled;
            var (url, csrf) = ReadControlCenterMeta();
            if (!string.IsNullOrWhiteSpace(url) && !string.IsNullOrWhiteSpace(csrf))
            {
                try
                {
                    string ep = resume ? "/api/resume" : "/api/kill";
                    using var req = new HttpRequestMessage(HttpMethod.Post, $"{url}{ep}")
                    {
                        Content = new StringContent("{}", Encoding.UTF8, "application/json")
                    };
                    req.Headers.Add("X-CU-CSRF", csrf);
                    await _http.SendAsync(req);
                    RefreshState();
                    return;
                }
                catch { }
            }

            try
            {
                string kf = Path.Combine(_stateDir, "KILL_SWITCH");
                if (resume)
                {
                    if (File.Exists(kf)) File.Delete(kf);
                }
                else
                {
                    File.WriteAllText(kf, "{\"source\":\"tray\",\"reason\":\"USER_TRAY_KILL\"}");
                }
                RefreshState();
            }
            catch { }
        }

        private void RefreshState()
        {
            _isKilled = File.Exists(Path.Combine(_stateDir, "KILL_SWITCH"));
            _currentMode = "strict";
            _remainingSec = null;

            try
            {
                string profPath = Path.Combine(_stateDir, "policy_profile.json");
                if (File.Exists(profPath))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(profPath));
                    string m = doc.RootElement.TryGetProperty("mode", out var mp) ? (mp.GetString() ?? "strict").ToLowerInvariant() : "strict";
                    _currentMode = m is "turbo" or "unrestricted" ? m : "strict";
                    if (_currentMode == "unrestricted" &&
                        doc.RootElement.TryGetProperty("expiresAtUtc", out var ep) &&
                        DateTime.TryParse(ep.GetString(), null, System.Globalization.DateTimeStyles.RoundtripKind, out DateTime expUtc))
                    {
                        int rem = (int)Math.Floor((expUtc.ToUniversalTime() - DateTime.UtcNow).TotalSeconds);
                        if (rem <= 0)
                            _currentMode = "strict";
                        else
                            _remainingSec = rem;
                    }
                }
            }
            catch { }

            string modeLabel = _isKilled
                ? "ĐÃ DỪNG (KILL)"
                : _currentMode switch
                {
                    "turbo" => "Turbo",
                    "unrestricted" => _remainingSec.HasValue
                        ? $"Toàn Quyền ({_remainingSec.Value / 60:D2}:{_remainingSec.Value % 60:D2})"
                        : "Toàn Quyền",
                    _ => "An Toàn"
                };

            _headerItem.Text = $"Trạng thái: {modeLabel}";
            _safeItem.Checked = !_isKilled && _currentMode == "strict";
            _turboItem.Checked = !_isKilled && _currentMode == "turbo";
            _unresItem.Checked = !_isKilled && _currentMode == "unrestricted";
            _killToggleItem.Text = _isKilled ? "▶ Tiếp tục hoạt động (Resume)" : "🛑 DỪNG KHẨN CẤP (Kill Switch)";

            string tip = $"Computer Use — {modeLabel} (Click: Mở Dashboard)";
            _notifyIcon.Text = tip.Length > 63 ? tip[..63] : tip;

            string visKey = _isKilled ? "killed" : _currentMode;
            if (visKey != _lastVisualKey)
            {
                _lastVisualKey = visKey;
                UpdateBadgeIcon(visKey);
            }

            if (!_stayOpen)
            {
                bool hasControlCenter = File.Exists(Path.Combine(_stateDir, "control_center.json"));
                string clientsDir = Path.Combine(_stateDir, "clients");
                bool hasLeases = Directory.Exists(clientsDir) && Directory.EnumerateFiles(clientsDir, "*.lease").Any();
                if (!hasControlCenter && !hasLeases)
                {
                    _idleTicks++;
                    if (_idleTicks >= 10)
                        ExitThread();
                }
                else
                {
                    _idleTicks = 0;
                }
            }
        }

        private void UpdateBadgeIcon(string modeKey)
        {
            Color fill = modeKey switch
            {
                "turbo" => Color.FromArgb(245, 158, 11),
                "unrestricted" => Color.FromArgb(239, 68, 68),
                "killed" => Color.FromArgb(153, 27, 27),
                _ => Color.FromArgb(34, 197, 94)
            };

            using var bmp = new Bitmap(32, 32);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using var bgBrush = new SolidBrush(Color.FromArgb(15, 23, 42));
                g.FillEllipse(bgBrush, 1, 1, 30, 30);
                using var ringPen = new Pen(fill, 3.2f);
                g.DrawEllipse(ringPen, 3, 3, 26, 26);

                if (modeKey == "killed")
                {
                    using var xPen = new Pen(Color.White, 3.2f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
                    g.DrawLine(xPen, 10, 10, 22, 22);
                    g.DrawLine(xPen, 22, 10, 10, 22);
                }
                else
                {
                    using var centerBrush = new SolidBrush(fill);
                    g.FillEllipse(centerBrush, 10, 10, 12, 12);
                }
            }

            IntPtr newHIcon = bmp.GetHicon();
            Icon newIcon = (Icon)Icon.FromHandle(newHIcon).Clone();
            DestroyIcon(newHIcon);

            var oldIcon = _currentIcon;
            _currentIcon = newIcon;
            _notifyIcon.Icon = newIcon;
            oldIcon?.Dispose();
            if (_currentHIcon != IntPtr.Zero)
            {
                DestroyIcon(_currentHIcon);
                _currentHIcon = IntPtr.Zero;
            }
        }

        protected override void ExitThreadCore()
        {
            _pollTimer.Stop();
            _pollTimer.Dispose();
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
            _currentIcon?.Dispose();
            _http.Dispose();
            base.ExitThreadCore();
        }
    }
}
