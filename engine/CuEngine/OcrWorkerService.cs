using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace CuEngine;

/// <summary>
/// Long-lived warm PowerShell WinRT Windows.Media.Ocr worker hosted inside CuEngine.
/// Processes in-memory PNG bytes over base64 JSON stdin/stdout with zero raw temp images on disk.
/// </summary>
public static class OcrWorkerService
{
    private static readonly object s_lock = new();
    private static Process? s_proc;
    private static bool s_exitHooked = false;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private const string WorkerScript = """
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Foundation, ContentType=WindowsRuntime]
$null = [Windows.Storage.Streams.RandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime]

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($WinRtTask, $ResultType) {
    $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}

$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (-not $engine) {
    $null = [Windows.Globalization.Language, Windows.Foundation, ContentType=WindowsRuntime]
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage([Windows.Globalization.Language]::new("en-US"))
}

[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::WriteLine("READY")
[Console]::Out.Flush()

while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { break }
    if ($line.Trim() -eq "") { continue }
    try {
        $req = $line | ConvertFrom-Json
        $ms = $null
        if ($req.pngBase64) {
            $bytes = [Convert]::FromBase64String($req.pngBase64)
            $ms = New-Object System.IO.MemoryStream(,$bytes)
        } elseif ($req.imagePath -and [System.IO.File]::Exists($req.imagePath)) {
            $bytes = [System.IO.File]::ReadAllBytes($req.imagePath)
            $ms = New-Object System.IO.MemoryStream(,$bytes)
        } else {
            [Console]::WriteLine(([PSCustomObject]@{ ok = $false; error = "No pngBase64 or valid imagePath" } | ConvertTo-Json -Compress))
            [Console]::Out.Flush()
            continue
        }
        try {
            $ras = [System.IO.WindowsRuntimeStreamExtensions]::AsRandomAccessStream($ms)
            $decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($ras)) ([Windows.Graphics.Imaging.BitmapDecoder])
            $sbmp = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        } finally {
            $ms.Dispose()
        }

        $result = Await ($engine.RecognizeAsync($sbmp)) ([Windows.Media.Ocr.OcrResult])
        $wordsList = @()
        foreach ($l in $result.Lines) {
            foreach ($w in $l.Words) {
                $b = $w.BoundingRect
                $wordsList += @{
                    text = $w.Text
                    x = [double]$b.X
                    y = [double]$b.Y
                    w = [double]$b.Width
                    h = [double]$b.Height
                }
            }
        }
        $resp = @{
            ok = $true
            words = $wordsList
            rawText = $result.Text
        }
        [Console]::WriteLine(($resp | ConvertTo-Json -Compress -Depth 8))
        [Console]::Out.Flush()
    } catch {
        [Console]::WriteLine(([PSCustomObject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress))
        [Console]::Out.Flush()
    }
}
""";

    private sealed record RawWord(string Text, double X, double Y, double W, double H);

    private static bool EnsureWorkerLocked()
    {
        if (s_proc != null && !s_proc.HasExited)
            return true;

        ShutdownLocked();
        try
        {
            if (!s_exitHooked)
            {
                s_exitHooked = true;
                AppDomain.CurrentDomain.ProcessExit += (_, _) => Shutdown();
            }

            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(WorkerScript));
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -EncodedCommand {encoded}",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardInputEncoding = new UTF8Encoding(false),
                StandardOutputEncoding = new UTF8Encoding(false),
                StandardErrorEncoding = new UTF8Encoding(false)
            };

            var p = Process.Start(psi);
            if (p == null) return false;
            string? readyLine = p.StandardOutput.ReadLine();
            if (readyLine == null || !readyLine.Contains("READY", StringComparison.Ordinal))
            {
                try { p.Kill(); } catch { }
                p.Dispose();
                return false;
            }
            s_proc = p;
            return true;
        }
        catch
        {
            ShutdownLocked();
            return false;
        }
    }

    public static void WarmUpAsync()
    {
        var t = new Thread(() =>
        {
            lock (s_lock)
            {
                EnsureWorkerLocked();
            }
        })
        { IsBackground = true };
        t.Start();
    }

    private static void ShutdownLocked()
    {
        if (s_proc != null)
        {
            try { s_proc.StandardInput.Close(); } catch { }
            try { s_proc.StandardOutput.Close(); } catch { }
            try { s_proc.StandardError.Close(); } catch { }
            try
            {
                if (!s_proc.HasExited)
                    s_proc.Kill();
            }
            catch { }
            try { s_proc.Dispose(); } catch { }
            s_proc = null;
        }
    }

    public static void Shutdown()
    {
        lock (s_lock)
        {
            ShutdownLocked();
        }
    }

    public static byte[] EncodeBgraToPngBytes(byte[] bgra, int imgW, int imgH, int rx, int ry, int rw, int rh)
    {
        rx = Math.Clamp(rx, 0, Math.Max(0, imgW - 1));
        ry = Math.Clamp(ry, 0, Math.Max(0, imgH - 1));
        rw = Math.Clamp(rw, 1, Math.Max(1, imgW - rx));
        rh = Math.Clamp(rh, 1, Math.Max(1, imgH - ry));

        BitmapSource src = BitmapSource.Create(imgW, imgH, 96.0, 96.0, PixelFormats.Bgr32, null, bgra, imgW * 4);
        if (rx > 0 || ry > 0 || rw < imgW || rh < imgH)
        {
            src = new CroppedBitmap(src, new Int32Rect(rx, ry, rw, rh));
        }

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(src));
        using var ms = new MemoryStream();
        encoder.Save(ms);
        return ms.ToArray();
    }

    public static List<OcrPhraseDto> RecognizePngBytes(
        byte[] pngBytes,
        RectDto originBounds,
        out string rawText,
        out double elapsedMs)
    {
        var sw = Stopwatch.StartNew();
        rawText = string.Empty;
        var phrases = new List<OcrPhraseDto>();
        if (pngBytes.Length == 0)
        {
            elapsedMs = 0;
            return phrases;
        }

        string? outLine;
        lock (s_lock)
        {
            if (!EnsureWorkerLocked() || s_proc == null)
            {
                elapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 2);
                return phrases;
            }

            try
            {
                string reqJson = JsonSerializer.Serialize(new { pngBase64 = Convert.ToBase64String(pngBytes) });
                s_proc.StandardInput.WriteLine(reqJson);
                s_proc.StandardInput.Flush();
                outLine = s_proc.StandardOutput.ReadLine();
            }
            catch
            {
                ShutdownLocked();
                elapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 2);
                return phrases;
            }
        }

        sw.Stop();
        elapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 2);
        if (string.IsNullOrWhiteSpace(outLine))
            return phrases;

        try
        {
            using var doc = JsonDocument.Parse(outLine);
            if (!doc.RootElement.TryGetProperty("ok", out var okProp) || !okProp.GetBoolean())
                return phrases;

            if (doc.RootElement.TryGetProperty("rawText", out var rtProp) && rtProp.ValueKind == JsonValueKind.String)
                rawText = rtProp.GetString() ?? string.Empty;

            var words = new List<RawWord>();
            if (doc.RootElement.TryGetProperty("words", out var wProp) && wProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in wProp.EnumerateArray())
                {
                    string t = item.TryGetProperty("text", out var tp) ? (tp.GetString() ?? "") : "";
                    double x = item.TryGetProperty("x", out var xp) ? xp.GetDouble() : 0;
                    double y = item.TryGetProperty("y", out var yp) ? yp.GetDouble() : 0;
                    double w = item.TryGetProperty("w", out var wp) ? wp.GetDouble() : 0;
                    double h = item.TryGetProperty("h", out var hp) ? hp.GetDouble() : 0;
                    if (!string.IsNullOrWhiteSpace(t) && w > 0 && h > 0)
                        words.Add(new RawWord(t, x, y, w, h));
                }
            }

            phrases = GroupWordsToPhrases(words, originBounds);
        }
        catch
        {
            // Return partial/empty on malformed OCR JSON
        }

        return phrases;
    }

    public static string RecognizeBgraPatchText(
        byte[] bgra,
        int imgW,
        int imgH,
        int rx,
        int ry,
        int rw,
        int rh,
        out double elapsedMs)
    {
        // Expand patch slightly by 6px so edge glyphs are not clipped for WinRT OCR.
        int px = Math.Max(0, rx - 6);
        int py = Math.Max(0, ry - 6);
        int pw = Math.Min(imgW - px, rw + 12);
        int ph = Math.Min(imgH - py, rh + 12);
        if (pw < 8 || ph < 8)
        {
            elapsedMs = 0;
            return string.Empty;
        }
        byte[] png = EncodeBgraToPngBytes(bgra, imgW, imgH, px, py, pw, ph);
        _ = RecognizePngBytes(png, new RectDto(0, 0, pw, ph), out string rawText, out elapsedMs);
        return rawText.Trim();
    }

    private static List<OcrPhraseDto> GroupWordsToPhrases(List<RawWord> words, RectDto originBounds)
    {
        var phrases = new List<OcrPhraseDto>();
        if (words.Count == 0) return phrases;

        var sorted = words.OrderBy(w => Math.Round(w.Y / 10.0)).ThenBy(w => w.X).ToList();
        var current = new List<RawWord> { sorted[0] };

        void Flush()
        {
            if (current.Count == 0) return;
            string text = string.Join(" ", current.Select(w => w.Text)).Trim();
            double minX = current.Min(w => w.X);
            double minY = current.Min(w => w.Y);
            double maxX = current.Max(w => w.X + w.W);
            double maxY = current.Max(w => w.Y + w.H);
            phrases.Add(new OcrPhraseDto(
                text,
                new RectDto(
                    Math.Round(originBounds.X + minX, 1),
                    Math.Round(originBounds.Y + minY, 1),
                    Math.Round(Math.Max(6.0, maxX - minX), 1),
                    Math.Round(Math.Max(6.0, maxY - minY), 1)
                ),
                0.92
            ));
            current.Clear();
        }

        for (int i = 1; i < sorted.Count; i++)
        {
            var prev = current[^1];
            var cur = sorted[i];
            double hGap = cur.X - (prev.X + prev.W);
            double vDiff = Math.Abs(cur.Y - prev.Y);
            double maxGap = Math.Max(18.0, prev.H * 1.15);
            if (hGap <= maxGap && vDiff <= Math.Max(6.0, prev.H * 0.55))
            {
                current.Add(cur);
            }
            else
            {
                Flush();
                current.Add(cur);
            }
        }
        Flush();
        return phrases;
    }
}
