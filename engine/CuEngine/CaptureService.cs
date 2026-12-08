using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace CuEngine;

/// <summary>
/// Captures desktop windows (real WGC IsBorderRequired=false pipeline + PrintWindow/BitBlt fallback),
/// redacts L3 sensitive pixels, crops/downscales Tier 3 ROIs strictly inside snapshots/,
/// detects UI boxes (color + Sobel edge), computes multi-signal v2 visual patch fingerprints,
/// and executes non-intrusive visual clicks with daemon-side live OCR policy verification.
/// </summary>
public static class CaptureService
{
    private static readonly ConcurrentDictionary<IntPtr, string> s_wgcFailCache = new();

    public static bool CheckStateLocks(string? stateDir, out string status, out string detail)
    {
        if (!string.IsNullOrWhiteSpace(stateDir))
        {
            string killPath = Path.Combine(stateDir, "KILL_SWITCH");
            if (File.Exists(killPath))
            {
                status = "KILLED_BY_USER";
                detail = "KILL_SWITCH file is active.";
                return false;
            }

            string pausedPath = Path.Combine(stateDir, "PAUSED_FOR_HUMAN");
            if (File.Exists(pausedPath))
            {
                status = "PAUSED_FOR_HUMAN";
                detail = "PAUSED_FOR_HUMAN state is active.";
                return false;
            }
        }

        status = "OK";
        detail = string.Empty;
        return true;
    }

    /// <summary>
    /// Computes a multi-signal v2 visual patch fingerprint that distinguishes flat buttons:
    /// v2:&lt;16hex_boxavg_dhash&gt;:&lt;16hex_ink_grid&gt;:&lt;6hex_mean_rgb&gt;:&lt;4hex_edge_u16&gt;
    /// </summary>
    public static string ComputePatchFingerprint(byte[] bgra, int imgW, int imgH, int rx, int ry, int rw, int rh)
    {
        if (bgra.Length < imgW * imgH * 4 || imgW <= 0 || imgH <= 0)
            return "v2:0000000000000000:0000000000000000:000000:0000";

        rx = Math.Clamp(rx, 0, Math.Max(0, imgW - 1));
        ry = Math.Clamp(ry, 0, Math.Max(0, imgH - 1));
        rw = Math.Clamp(rw, 1, Math.Max(1, imgW - rx));
        rh = Math.Clamp(rh, 1, Math.Max(1, imgH - ry));

        const int gridW = 9;
        const int gridH = 8;
        Span<double> cellLuma = stackalloc double[gridW * gridH];
        Span<double> cellEdge = stackalloc double[8 * 8];

        long sumR = 0, sumG = 0, sumB = 0;
        long totalSamples = 0;
        double totalEdge = 0;

        for (int gy = 0; gy < gridH; gy++)
        {
            int y0 = ry + (gy * rh) / gridH;
            int y1 = Math.Max(y0 + 1, ry + ((gy + 1) * rh) / gridH);
            y1 = Math.Min(imgH, y1);

            for (int gx = 0; gx < gridW; gx++)
            {
                int x0 = rx + (gx * rw) / gridW;
                int x1 = Math.Max(x0 + 1, rx + ((gx + 1) * rw) / gridW);
                x1 = Math.Min(imgW, x1);

                double cLuma = 0;
                double cEdge = 0;
                int cCount = 0;
                int stepY = (y1 - y0) > 12 ? 2 : 1;
                int stepX = (x1 - x0) > 24 ? 2 : 1;

                for (int y = y0; y < y1; y += stepY)
                {
                    int rowOff = y * imgW;
                    int nextRowOff = Math.Min(imgH - 1, y + 1) * imgW;
                    for (int x = x0; x < x1; x += stepX)
                    {
                        int idx = (rowOff + x) * 4;
                        byte b = bgra[idx];
                        byte g = bgra[idx + 1];
                        byte r = bgra[idx + 2];
                        double lum = 0.299 * r + 0.587 * g + 0.114 * b;
                        cLuma += lum;
                        sumR += r;
                        sumG += g;
                        sumB += b;

                        int rIdx = (rowOff + Math.Min(imgW - 1, x + 1)) * 4;
                        int dIdx = (nextRowOff + x) * 4;
                        double edge = Math.Abs(r - bgra[rIdx + 2]) + Math.Abs(g - bgra[rIdx + 1]) + Math.Abs(b - bgra[rIdx])
                                    + Math.Abs(r - bgra[dIdx + 2]) + Math.Abs(g - bgra[dIdx + 1]) + Math.Abs(b - bgra[dIdx]);
                        cEdge += edge;
                        cCount++;
                    }
                }

                if (cCount > 0)
                {
                    cellLuma[gy * gridW + gx] = cLuma / cCount;
                    totalSamples += cCount;
                    totalEdge += cEdge;
                    if (gx < 8)
                        cellEdge[gy * 8 + gx] = cEdge / cCount;
                }
            }
        }

        ulong dhash = 0;
        int bitIdx = 0;
        for (int gy = 0; gy < 8; gy++)
        {
            for (int gx = 0; gx < 8; gx++)
            {
                if (cellLuma[gy * gridW + gx + 1] > cellLuma[gy * gridW + gx] + 0.5)
                    dhash |= 1UL << (63 - bitIdx);
                bitIdx++;
            }
        }

        double meanR = totalSamples > 0 ? (double)sumR / totalSamples : 0;
        double meanG = totalSamples > 0 ? (double)sumG / totalSamples : 0;
        double meanB = totalSamples > 0 ? (double)sumB / totalSamples : 0;
        double meanLuma = 0.299 * meanR + 0.587 * meanG + 0.114 * meanB;
        double avgEdge = totalSamples > 0 ? totalEdge / totalSamples : 0;

        ulong inkGrid = 0;
        bitIdx = 0;
        for (int gy = 0; gy < 8; gy++)
        {
            for (int gx = 0; gx < 8; gx++)
            {
                double lumDiff = Math.Abs(cellLuma[gy * gridW + gx] - meanLuma);
                double eVal = cellEdge[gy * 8 + gx];
                if (lumDiff > 6.0 || eVal > Math.Max(14.0, avgEdge * 1.15))
                    inkGrid |= 1UL << (63 - bitIdx);
                bitIdx++;
            }
        }

        byte rByte = (byte)Math.Clamp((int)Math.Round(meanR), 0, 255);
        byte gByte = (byte)Math.Clamp((int)Math.Round(meanG), 0, 255);
        byte bByte = (byte)Math.Clamp((int)Math.Round(meanB), 0, 255);
        ushort edgeU16 = (ushort)Math.Clamp((int)Math.Round(avgEdge * 100.0), 0, 65535);

        return $"v2:{dhash:x16}:{inkGrid:x16}:{rByte:x2}{gByte:x2}{bByte:x2}:{edgeU16:x4}";
    }

    public static string ComputeDHashHex(byte[] bgra, int imgW, int imgH, int rx, int ry, int rw, int rh)
    {
        return ComputePatchFingerprint(bgra, imgW, imgH, rx, ry, rw, rh);
    }

    public static double ComputeHashSimilarity(string? fpA, string? fpB)
    {
        if (string.IsNullOrWhiteSpace(fpA) || string.IsNullOrWhiteSpace(fpB))
            return 0.0;

        string a = fpA.Trim();
        string b = fpB.Trim();

        if (a.StartsWith("v2:", StringComparison.Ordinal) && b.StartsWith("v2:", StringComparison.Ordinal))
        {
            var pa = a.Split(':');
            var pb = b.Split(':');
            if (pa.Length != 5 || pb.Length != 5) return 0.0;
            try
            {
                ulong d1 = Convert.ToUInt64(pa[1], 16);
                ulong d2 = Convert.ToUInt64(pb[1], 16);
                ulong i1 = Convert.ToUInt64(pa[2], 16);
                ulong i2 = Convert.ToUInt64(pb[2], 16);
                int rgb1 = Convert.ToInt32(pa[3], 16);
                int rgb2 = Convert.ToInt32(pb[3], 16);
                int e1 = Convert.ToInt32(pa[4], 16);
                int e2 = Convert.ToInt32(pb[4], 16);

                double dSim = 1.0 - (BitOperations.PopCount(d1 ^ d2) / 64.0);
                double iSim = 1.0 - (BitOperations.PopCount(i1 ^ i2) / 64.0);

                int r1 = (rgb1 >> 16) & 0xFF, g1 = (rgb1 >> 8) & 0xFF, b1 = rgb1 & 0xFF;
                int r2 = (rgb2 >> 16) & 0xFF, g2 = (rgb2 >> 8) & 0xFF, b2 = rgb2 & 0xFF;
                int rgbDist = Math.Abs(r1 - r2) + Math.Abs(g1 - g2) + Math.Abs(b1 - b2);
                double rgbSim = Math.Max(0.0, 1.0 - (rgbDist / 90.0));

                double edgeSim = Math.Max(0.0, 1.0 - (Math.Abs(e1 - e2) / 4500.0));
                double structSim = 0.45 * dSim + 0.55 * iSim;
                return Math.Min(Math.Min(rgbSim, edgeSim), structSim);
            }
            catch
            {
                return 0.0;
            }
        }

        try
        {
            ulong va = Convert.ToUInt64(a, 16);
            ulong vb = Convert.ToUInt64(b, 16);
            return 1.0 - (BitOperations.PopCount(va ^ vb) / 64.0);
        }
        catch
        {
            return 0.0;
        }
    }

    private static string ComputeWindowGridHash(byte[] bgra, int imgW, int imgH)
    {
        var sb = new StringBuilder(128);
        int cw = Math.Max(1, imgW / 4);
        int ch = Math.Max(1, imgH / 4);
        for (int gy = 0; gy < 4; gy++)
        {
            for (int gx = 0; gx < 4; gx++)
            {
                sb.Append(ComputePatchFingerprint(bgra, imgW, imgH, gx * cw, gy * ch, cw, ch)).Append('|');
            }
        }
        byte[] digest = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(digest).ToLowerInvariant()[..16];
    }

    private static bool TryCaptureWindowBgra(
        IntPtr hwnd,
        out byte[] bgra,
        out int width,
        out int height,
        out RectDto winRectDto,
        out int clientTopOffset,
        out string backend,
        out bool borderlessApplied,
        out string wgcDiagnostic)
    {
        bgra = Array.Empty<byte>();
        width = 0;
        height = 0;
        winRectDto = new RectDto(0, 0, 0, 0);
        clientTopOffset = 0;
        backend = "None";
        borderlessApplied = false;
        wgcDiagnostic = string.Empty;

        if (!Win32Native.GetWindowRect(hwnd, out Win32Native.RECT rc))
            return false;

        width = rc.Right - rc.Left;
        height = rc.Bottom - rc.Top;
        if (width <= 0 || height <= 0 || width > 8192 || height > 8192)
            return false;

        winRectDto = new RectDto(rc.Left, rc.Top, width, height);
        clientTopOffset = Win32Native.GetClientTopOffset(hwnd, rc);

        // 1. Try genuine Windows.Graphics.Capture (WGC) with IsBorderRequired = false first,
        // unless this HWND already failed WGC in this session (e.g., 0x80070005 in Low-Integrity sandbox).
        if (!s_wgcFailCache.TryGetValue(hwnd, out string? cachedDiag))
        {
            if (WgcCapture.TryCaptureWindowBgra(hwnd, width, height, out byte[] wgcPixels, out bool wgcBorderless, out string wgcDiag))
            {
                if (HasNonUniformPixels(wgcPixels, width, height))
                {
                    bgra = wgcPixels;
                    borderlessApplied = wgcBorderless;
                    backend = wgcBorderless ? "WGC_Borderless" : "WGC_Default";
                    wgcDiagnostic = wgcDiag;
                    return true;
                }
                wgcDiagnostic = "WGC returned uniform blank frame";
            }
            else
            {
                wgcDiagnostic = wgcDiag;
                if (wgcDiag.Contains("0x80070005", StringComparison.OrdinalIgnoreCase))
                    s_wgcFailCache[hwnd] = wgcDiag;
            }
        }
        else
        {
            wgcDiagnostic = cachedDiag;
        }

        // 2. Fallback: PrintWindow(PW_RENDERFULLCONTENT) -> BitBlt
        IntPtr hdcScreen = Win32Native.GetDC(IntPtr.Zero);
        if (hdcScreen == IntPtr.Zero)
            return false;

        IntPtr hdcMem = IntPtr.Zero;
        IntPtr hBitmap = IntPtr.Zero;
        IntPtr hOld = IntPtr.Zero;
        try
        {
            hdcMem = Win32Native.CreateCompatibleDC(hdcScreen);
            if (hdcMem == IntPtr.Zero)
                return false;

            var bmi = new Win32Native.BITMAPINFO
            {
                bmiHeader = new Win32Native.BITMAPINFOHEADER
                {
                    biSize = (uint)Marshal.SizeOf<Win32Native.BITMAPINFOHEADER>(),
                    biWidth = width,
                    biHeight = -height,
                    biPlanes = 1,
                    biBitCount = 32,
                    biCompression = 0,
                    biSizeImage = (uint)(width * height * 4)
                }
            };

            hBitmap = Win32Native.CreateDIBSection(hdcMem, ref bmi, 0, out IntPtr bitsPtr, IntPtr.Zero, 0);
            if (hBitmap == IntPtr.Zero || bitsPtr == IntPtr.Zero)
                return false;

            hOld = Win32Native.SelectObject(hdcMem, hBitmap);
            bool ok = Win32Native.PrintWindow(hwnd, hdcMem, Win32Native.PW_RENDERFULLCONTENT);
            byte[] buf = new byte[width * height * 4];
            if (ok)
            {
                Marshal.Copy(bitsPtr, buf, 0, buf.Length);
                if (!HasNonUniformPixels(buf, width, height))
                    ok = false;
            }

            if (ok)
            {
                bgra = buf;
                backend = "PrintWindow_PW_RENDERFULLCONTENT";
                return true;
            }

            IntPtr hdcWin = Win32Native.GetDC(hwnd);
            if (hdcWin != IntPtr.Zero)
            {
                try
                {
                    if (Win32Native.BitBlt(hdcMem, 0, 0, width, height, hdcWin, 0, 0, Win32Native.SRCCOPY))
                    {
                        Marshal.Copy(bitsPtr, buf, 0, buf.Length);
                        bgra = buf;
                        backend = "BitBlt";
                        return true;
                    }
                }
                finally
                {
                    Win32Native.ReleaseDC(hwnd, hdcWin);
                }
            }
            return false;
        }
        finally
        {
            if (hOld != IntPtr.Zero && hdcMem != IntPtr.Zero)
                Win32Native.SelectObject(hdcMem, hOld);
            if (hBitmap != IntPtr.Zero)
                Win32Native.DeleteObject(hBitmap);
            if (hdcMem != IntPtr.Zero)
                Win32Native.DeleteDC(hdcMem);
            Win32Native.ReleaseDC(IntPtr.Zero, hdcScreen);
        }
    }

    private static bool HasNonUniformPixels(byte[] bgra, int w, int h)
    {
        if (bgra.Length < 4 || w <= 0 || h <= 0) return false;
        int step = Math.Max(1, (w * h) / 256);
        byte r0 = bgra[2], g0 = bgra[1], b0 = bgra[0];
        for (int i = 0; i < w * h; i += step)
        {
            int idx = i * 4;
            if (bgra[idx] != b0 || bgra[idx + 1] != g0 || bgra[idx + 2] != r0)
                return true;
        }
        return false;
    }

    private static void RedactRectInBgra(byte[] bgra, int imgW, int imgH, RectDto winRect, RectDto targetScreenRect, int margin = 4)
    {
        int x0 = Math.Clamp((int)Math.Floor(targetScreenRect.X - winRect.X) - margin, 0, imgW);
        int y0 = Math.Clamp((int)Math.Floor(targetScreenRect.Y - winRect.Y) - margin, 0, imgH);
        int x1 = Math.Clamp((int)Math.Ceiling(targetScreenRect.X - winRect.X + targetScreenRect.W) + margin, 0, imgW);
        int y1 = Math.Clamp((int)Math.Ceiling(targetScreenRect.Y - winRect.Y + targetScreenRect.H) + margin, 0, imgH);
        for (int y = y0; y < y1; y++)
        {
            int rowOff = y * imgW;
            for (int x = x0; x < x1; x++)
            {
                int idx = (rowOff + x) * 4;
                bgra[idx] = 0;
                bgra[idx + 1] = 0;
                bgra[idx + 2] = 0;
                bgra[idx + 3] = 255;
            }
        }
    }

    private static void RedactSensitivePixelsInPlace(
        byte[] bgra,
        int imgW,
        int imgH,
        RectDto winRect,
        AutomationElement? windowEl,
        List<OcrPhraseDto>? ocrPhrases)
    {
        if (ocrPhrases != null)
        {
            foreach (var p in ocrPhrases)
            {
                if (PolicyGuard.IsL3SensitiveText(p.Text))
                {
                    RedactRectInBgra(bgra, imgW, imgH, winRect, p.Bounds, margin: 6);
                }
            }
        }

        if (windowEl != null)
        {
            try
            {
                var snap = UiaService.ScanWindowCached(windowEl, maxElements: 120);
                foreach (var el in snap.Elements)
                {
                    if (PolicyGuard.IsL3SensitiveText(el.Name) ||
                        PolicyGuard.IsL3SensitiveText(el.AutomationId) ||
                        PolicyGuard.IsL3SensitiveText(el.ValuePreview))
                    {
                        RedactRectInBgra(bgra, imgW, imgH, winRect, el.Bounds, margin: 4);
                    }
                }
            }
            catch { }
        }
    }

    public static List<DetectedBoxDto> DetectVisualBoxes(byte[] bgra, int imgW, int imgH, RectDto winRect, int clientTopOffset = 0)
    {
        var results = new List<DetectedBoxDto>();
        if (imgW < 40 || imgH < 40 || bgra.Length < imgW * imgH * 4)
            return results;

        int yStart = Math.Clamp(clientTopOffset > 0 ? clientTopOffset : 4, 4, Math.Max(4, imgH - 8));
        int yEnd = imgH - 6;
        const int xStart = 6;
        int xEnd = imgW - 6;
        if (xEnd <= xStart || yEnd <= yStart)
            return results;

        var colorCounts = new Dictionary<int, (int count, long sumB, long sumG, long sumR)>();
        for (int y = yStart; y < yEnd; y += 6)
        {
            int rowOff = y * imgW;
            for (int x = xStart; x < xEnd; x += 6)
            {
                int idx = (rowOff + x) * 4;
                byte b = bgra[idx], g = bgra[idx + 1], r = bgra[idx + 2];
                int key = ((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4);
                if (colorCounts.TryGetValue(key, out var cur))
                    colorCounts[key] = (cur.count + 1, cur.sumB + b, cur.sumG + g, cur.sumR + r);
                else
                    colorCounts[key] = (1, b, g, r);
            }
        }

        if (colorCounts.Count == 0)
            return results;

        var dom = colorCounts.Values.OrderByDescending(v => v.count).First();
        int bgB = (int)(dom.sumB / dom.count);
        int bgG = (int)(dom.sumG / dom.count);
        int bgR = (int)(dom.sumR / dom.count);

        int gw = (imgW + 1) / 2;
        int gh = (imgH + 1) / 2;
        int gyMin = yStart / 2;
        int gyMax = yEnd / 2;
        int gxMin = xStart / 2;
        int gxMax = xEnd / 2;
        var mask = new bool[gw * gh];

        for (int gy = gyMin; gy < gyMax; gy++)
        {
            int y = gy * 2;
            int rowOff = y * imgW;
            int downOff = Math.Min(imgH - 1, y + 2) * imgW;
            for (int gx = gxMin; gx < gxMax; gx++)
            {
                int x = gx * 2;
                int idx = (rowOff + x) * 4;
                int diff = Math.Abs(bgra[idx] - bgB) + Math.Abs(bgra[idx + 1] - bgG) + Math.Abs(bgra[idx + 2] - bgR);

                int rIdx = (rowOff + Math.Min(imgW - 1, x + 2)) * 4;
                int dIdx = (downOff + x) * 4;
                int edge = Math.Abs(bgra[idx] - bgra[rIdx]) + Math.Abs(bgra[idx + 1] - bgra[rIdx + 1]) + Math.Abs(bgra[idx + 2] - bgra[rIdx + 2])
                         + Math.Abs(bgra[idx] - bgra[dIdx]) + Math.Abs(bgra[idx + 1] - bgra[dIdx + 1]) + Math.Abs(bgra[idx + 2] - bgra[dIdx + 2]);

                if (diff > 34 || edge > 54)
                    mask[gy * gw + gx] = true;
            }
        }

        var visited = new bool[gw * gh];
        var rawBoxes = new List<(int minX, int minY, int maxX, int maxY)>();
        var queue = new Queue<(int gx, int gy)>();

        for (int gy = gyMin; gy < gyMax; gy++)
        {
            for (int gx = gxMin; gx < gxMax; gx++)
            {
                int pos = gy * gw + gx;
                if (!mask[pos] || visited[pos])
                    continue;

                visited[pos] = true;
                queue.Enqueue((gx, gy));
                int bMinX = gx, bMaxX = gx, bMinY = gy, bMaxY = gy;
                int pixelCount = 0;

                while (queue.Count > 0)
                {
                    var (cx, cy) = queue.Dequeue();
                    pixelCount++;
                    if (cx < bMinX) bMinX = cx;
                    if (cx > bMaxX) bMaxX = cx;
                    if (cy < bMinY) bMinY = cy;
                    if (cy > bMaxY) bMaxY = cy;

                    for (int dy = -2; dy <= 2; dy++)
                    {
                        int ny = cy + dy;
                        if (ny < gyMin || ny >= gyMax) continue;
                        for (int dx = -2; dx <= 2; dx++)
                        {
                            if (dx == 0 && dy == 0) continue;
                            int nx = cx + dx;
                            if (nx < gxMin || nx >= gxMax) continue;
                            int npos = ny * gw + nx;
                            if (mask[npos] && !visited[npos])
                            {
                                visited[npos] = true;
                                queue.Enqueue((nx, ny));
                            }
                        }
                    }
                }

                if (pixelCount < 8)
                    continue;

                rawBoxes.Add((bMinX * 2, bMinY * 2, Math.Min(imgW - 1, bMaxX * 2 + 2), Math.Min(imgH - 1, bMaxY * 2 + 2)));
            }
        }

        bool merged = true;
        while (merged)
        {
            merged = false;
            for (int i = 0; i < rawBoxes.Count && !merged; i++)
            {
                for (int j = i + 1; j < rawBoxes.Count; j++)
                {
                    var a = rawBoxes[i];
                    var b = rawBoxes[j];
                    int vOverlap = Math.Min(a.maxY, b.maxY) - Math.Max(a.minY, b.minY);
                    int minH = Math.Min(a.maxY - a.minY, b.maxY - b.minY);
                    int hGap = Math.Max(b.minX - a.maxX, a.minX - b.maxX);
                    if (vOverlap >= Math.Max(4, minH / 2) && hGap <= 10)
                    {
                        int cw = Math.Max(a.maxX, b.maxX) - Math.Min(a.minX, b.minX);
                        int ch = Math.Max(a.maxY, b.maxY) - Math.Min(a.minY, b.minY);
                        if (cw <= 520 && ch <= 160)
                        {
                            rawBoxes[i] = (
                                Math.Min(a.minX, b.minX),
                                Math.Min(a.minY, b.minY),
                                Math.Max(a.maxX, b.maxX),
                                Math.Max(a.maxY, b.maxY)
                            );
                            rawBoxes.RemoveAt(j);
                            merged = true;
                            break;
                        }
                    }
                }
            }
        }

        double winArea = Math.Max(1.0, imgW * imgH);
        foreach (var (x1, y1, x2, y2) in rawBoxes.OrderBy(r => r.minY).ThenBy(r => r.minX))
        {
            int w = x2 - x1;
            int h = y2 - y1;
            if (w < 12 || h < 12 || w > 520 || h > 160)
                continue;
            if ((w * h) / winArea > 0.65)
                continue;

            string pHash = ComputePatchFingerprint(bgra, imgW, imgH, x1, y1, w, h);
            results.Add(new DetectedBoxDto(
                new RectDto(Math.Round(winRect.X + x1, 1), Math.Round(winRect.Y + y1, 1), w, h),
                "VisualBox",
                0.85,
                pHash
            ));
            if (results.Count >= 48)
                break;
        }

        return results;
    }

    private static (int outW, int outH) SavePngFromBgra(
        byte[] bgra,
        int imgW,
        int imgH,
        RectDto winRect,
        RectDto? cropRect,
        int pad,
        int maxDim,
        string outPath)
    {
        BitmapSource src = BitmapSource.Create(
            imgW, imgH, 96.0, 96.0, PixelFormats.Bgr32, null, bgra, imgW * 4);

        if (cropRect != null && cropRect.W > 0 && cropRect.H > 0)
        {
            int padClamped = Math.Clamp(pad, 0, 256);
            int lx = (int)Math.Floor(cropRect.X - winRect.X) - padClamped;
            int ly = (int)Math.Floor(cropRect.Y - winRect.Y) - padClamped;
            int rx = (int)Math.Ceiling(cropRect.X - winRect.X + cropRect.W) + padClamped;
            int ry = (int)Math.Ceiling(cropRect.Y - winRect.Y + cropRect.H) + padClamped;

            int cx = Math.Clamp(lx, 0, Math.Max(0, imgW - 1));
            int cy = Math.Clamp(ly, 0, Math.Max(0, imgH - 1));
            int cw = Math.Clamp(rx - cx, 1, imgW - cx);
            int ch = Math.Clamp(ry - cy, 1, imgH - cy);
            src = new CroppedBitmap(src, new Int32Rect(cx, cy, cw, ch));
        }

        int curW = src.PixelWidth;
        int curH = src.PixelHeight;
        if (maxDim > 0 && Math.Max(curW, curH) > maxDim)
        {
            double scale = (double)maxDim / Math.Max(curW, curH);
            src = new TransformedBitmap(src, new ScaleTransform(scale, scale));
            curW = src.PixelWidth;
            curH = src.PixelHeight;
        }

        string fullPath = Path.GetFullPath(outPath);
        string? dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(src));
        // C3 Hardening: FileMode.CreateNew prevents overwriting existing files.
        using var fs = new FileStream(fullPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        encoder.Save(fs);

        return (curW, curH);
    }

    /// <summary>
    /// C3 Hardening: Confines capture/ROI PNG output strictly to &lt;stateDir&gt;\snapshots\*.png
    /// with no path traversal, no L3 sensitive names, and no overwrites.
    /// </summary>
    public static bool IsSafeOutPath(string outPath, string? stateDir, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(outPath))
        {
            reason = "Empty output path.";
            return false;
        }
        if (string.IsNullOrWhiteSpace(stateDir))
        {
            reason = "StateDir required to confine PNG output to snapshots/.";
            return false;
        }
        if (!outPath.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
        {
            reason = "Output file must have .png extension.";
            return false;
        }
        if (outPath.Contains("..", StringComparison.Ordinal))
        {
            reason = "Path traversal '..' is prohibited.";
            return false;
        }

        string fullOut = Path.GetFullPath(outPath);
        string snapRoot = Path.GetFullPath(Path.Combine(stateDir, "snapshots"));
        string snapPrefix = snapRoot.EndsWith(Path.DirectorySeparatorChar) ? snapRoot : snapRoot + Path.DirectorySeparatorChar;
        if (!fullOut.StartsWith(snapPrefix, StringComparison.OrdinalIgnoreCase))
        {
            reason = "Output path must reside inside <stateDir>/snapshots/.";
            return false;
        }

        string rel = fullOut[snapPrefix.Length..];
        if (PolicyGuard.IsL3SensitiveText(rel))
        {
            reason = "L3 sensitive filename blocked.";
            return false;
        }
        if (File.Exists(fullOut))
        {
            reason = "Refusing to overwrite existing file (CreateNew enforced).";
            return false;
        }
        return true;
    }

    public static CaptureResultDto CaptureWindow(CaptureRequest req)
    {
        var sw = Stopwatch.StartNew();
        if (!CheckStateLocks(req.StateDir, out string lockStatus, out string lockDetail))
        {
            return new CaptureResultDto(false, lockStatus, null, "None", false, 0, 0, null, "", new List<DetectedBoxDto>(), Math.Round(sw.Elapsed.TotalMilliseconds, 2), lockDetail);
        }

        AutomationElement? winEl = UiaService.ResolveWindow(req.Hwnd, req.App);
        if (winEl == null)
        {
            return new CaptureResultDto(false, "WINDOW_NOT_FOUND", null, "None", false, 0, 0, null, "", new List<DetectedBoxDto>(), Math.Round(sw.Elapsed.TotalMilliseconds, 2), "No matching visible window found.");
        }

        WindowDto winDto = UiaService.BuildWindowDto(winEl);
        if (PolicyGuard.IsL3Window(winDto.ProcessName, winDto.Title))
        {
            return new CaptureResultDto(false, "DENIED_L3", winDto, "None", false, 0, 0, null, "", new List<DetectedBoxDto>(), Math.Round(sw.Elapsed.TotalMilliseconds, 2), "L3 sensitive window capture blocked.");
        }

        IntPtr hwnd = UiaService.ParseHwnd(winDto.Hwnd);
        if (!PipSessionService.ValidateWindowAccess(req.StateDir, hwnd, winDto.Pid, out string pipStatus, out string pipDetail))
        {
            return new CaptureResultDto(false, pipStatus, winDto, "None", false, 0, 0, null, "", new List<DetectedBoxDto>(), Math.Round(sw.Elapsed.TotalMilliseconds, 2), pipDetail);
        }
        if (!TryCaptureWindowBgra(hwnd, out byte[] bgra, out int imgW, out int imgH, out RectDto winRect, out int clientTopOffset, out string backend, out bool borderlessApplied, out string wgcDiag))
        {
            return new CaptureResultDto(false, "CAPTURE_FAILED", winDto, backend, borderlessApplied, 0, 0, null, "", new List<DetectedBoxDto>(), Math.Round(sw.Elapsed.TotalMilliseconds, 2), "WGC, PrintWindow, and BitBlt capture failed.", null, clientTopOffset, wgcDiag);
        }

        // Unify WindowDto.Bounds to GetWindowRect pixel origin (M4)
        winDto = winDto with { Bounds = winRect };

        string winHash = ComputeWindowGridHash(bgra, imgW, imgH);
        var boxes = (req.DetectBoxes && req.CropRect == null)
            ? DetectVisualBoxes(bgra, imgW, imgH, winRect, clientTopOffset)
            : new List<DetectedBoxDto>();

        List<OcrPhraseDto>? ocrPhrases = null;
        bool needOcr = req.IncludeOcr || (!string.IsNullOrWhiteSpace(req.OutPath) && req.RedactL3Pixels);
        if (needOcr)
        {
            byte[] pngInRam = OcrWorkerService.EncodeBgraToPngBytes(bgra, imgW, imgH, 0, 0, imgW, imgH);
            ocrPhrases = OcrWorkerService.RecognizePngBytes(pngInRam, winRect, out _, out _);
        }

        int outW = imgW;
        int outH = imgH;
        string? savedPath = null;
        if (!string.IsNullOrWhiteSpace(req.OutPath))
        {
            if (!IsSafeOutPath(req.OutPath, req.StateDir, out string pathErr))
            {
                return new CaptureResultDto(false, "DENIED_L3", winDto, backend, borderlessApplied, 0, 0, null, "", new List<DetectedBoxDto>(), Math.Round(sw.Elapsed.TotalMilliseconds, 2), pathErr, null, clientTopOffset, wgcDiag);
            }
            if (req.RedactL3Pixels)
            {
                RedactSensitivePixelsInPlace(bgra, imgW, imgH, winRect, winEl, ocrPhrases);
            }
            (outW, outH) = SavePngFromBgra(bgra, imgW, imgH, winRect, req.CropRect, req.Pad, req.MaxDim, req.OutPath);
            savedPath = Path.GetFullPath(req.OutPath);
        }

        // Redact L3 phrases before returning OCR output to client
        if (ocrPhrases != null)
        {
            ocrPhrases = ocrPhrases.Select(p =>
                PolicyGuard.IsL3SensitiveText(p.Text)
                    ? p with { Text = "[REDACTED_L3_SENSITIVE_ELEMENT]" }
                    : p).ToList();
        }

        sw.Stop();
        return new CaptureResultDto(true, "OK", winDto, backend, borderlessApplied, outW, outH, savedPath, winHash, boxes, Math.Round(sw.Elapsed.TotalMilliseconds, 2), null, ocrPhrases, clientTopOffset, wgcDiag);
    }

    private static bool OcrTextMatchesClaimed(string claimed, string liveOcr)
    {
        string c = PolicyGuard.FoldConfusables(PolicyGuard.NormalizeForPolicy(claimed)).Trim().ToLowerInvariant();
        string l = PolicyGuard.FoldConfusables(PolicyGuard.NormalizeForPolicy(liveOcr)).Trim().ToLowerInvariant();
        if (c.Length == 0 || l.Length == 0) return false;
        if (l.Contains(c, StringComparison.Ordinal) || c.Contains(l, StringComparison.Ordinal))
            return true;

        var cToks = Regex.Matches(c, @"[a-z0-9]{2,}").Select(m => m.Value).ToHashSet();
        var lToks = Regex.Matches(l, @"[a-z0-9]{2,}").Select(m => m.Value).ToHashSet();
        if (cToks.Count == 0 || lToks.Count == 0) return false;
        int overlap = cToks.Count(t => lToks.Contains(t));
        return (double)overlap / Math.Max(cToks.Count, lToks.Count) >= 0.5;
    }

    public static ActionResult ExecuteVisionAtomic(VisionActionRequest req)
    {
        var sw = Stopwatch.StartNew();
        if (!CheckStateLocks(req.StateDir, out string lockStatus, out string lockDetail))
        {
            return new ActionResult(false, lockStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), lockDetail);
        }

        IntPtr hwnd = UiaService.ParseHwnd(req.Hwnd);
        if (hwnd == IntPtr.Zero || !Win32Native.IsWindow(hwnd))
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Target HWND is no longer a valid window.");

        Win32Native.GetWindowThreadProcessId(hwnd, out uint actualPid);
        if ((int)actualPid != req.ExpectedPid)
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), $"PID mismatch: expected {req.ExpectedPid}, actual {actualPid}.");

        int myRid = Win32Native.GetCurrentIntegrityRid();
        int targetRid = Win32Native.GetProcessIntegrityRid((int)actualPid);
        if (myRid >= 0 && targetRid > myRid)
        {
            return new ActionResult(false, "UIPI_DENIED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Executor integrity {Win32Native.IntegrityRidToName(myRid)} < target {Win32Native.IntegrityRidToName(targetRid)}.");
        }

        if (!PipSessionService.ValidateWindowAccess(req.StateDir, hwnd, (int)actualPid, out string pipStatus, out string pipDetail))
        {
            return new ActionResult(false, pipStatus, "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), pipDetail);
        }

        if (req.RequireForeground && Win32Native.GetForegroundWindow() != hwnd)
            return new ActionResult(false, "TOCTOU_FOCUS_CHANGED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Foreground HWND changed.");

        AutomationElement window;
        try
        {
            window = AutomationElement.FromHandle(hwnd);
        }
        catch (Exception ex)
        {
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), ex.Message);
        }

        WindowDto winDto = UiaService.BuildWindowDto(window);
        if (PolicyGuard.IsL3Window(winDto.ProcessName, winDto.Title, req.StateDir))
            return new ActionResult(false, "DENIED_L3", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), "L3 sensitive window blocked.");

        if (!TryCaptureWindowBgra(hwnd, out byte[] preBgra, out int imgW, out int imgH, out RectDto winRect, out _, out _, out _, out _))
            return new ActionResult(false, "CAPTURE_FAILED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Failed to capture live pixels for visual TOCTOU check.");

        string preGridHash = ComputeWindowGridHash(preBgra, imgW, imgH);
        int localX = (int)Math.Round(req.TargetBounds.X - winRect.X);
        int localY = (int)Math.Round(req.TargetBounds.Y - winRect.Y);
        int localW = Math.Max(8, (int)Math.Round(req.TargetBounds.W));
        int localH = Math.Max(8, (int)Math.Round(req.TargetBounds.H));

        // C1 Hardening: Daemon independently OCRs the live target patch instead of trusting client ElementName.
        string liveOcrText = OcrWorkerService.RecognizeBgraPatchText(preBgra, imgW, imgH, localX, localY, localW, localH, out _);
        string claimedName = (req.ElementName ?? string.Empty).Trim();

        // Classify BOTH live OCR text and claimed ElementName so neither spoofing nor blind icon bypasses L2/L3.
        var (liveLevel, liveReason) = PolicyGuard.ClassifyAction(
            winDto.ProcessName, winDto.Title, "VisionElement", liveOcrText, string.Empty, string.Empty, req.Action, req.Value, req.StateDir);
        var (claimedLevel, claimedReason) = PolicyGuard.ClassifyAction(
            winDto.ProcessName, winDto.Title, "VisionElement", claimedName, string.Empty, string.Empty, req.Action, req.Value, req.StateDir);

        // 1. Always enforce L3 hard-deny first (on both live OCR and claimed name).
        if (liveLevel == "L3" || claimedLevel == "L3")
            return new ActionResult(false, "DENIED_L3", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), liveLevel == "L3" ? liveReason : claimedReason);

        // 2. Enforce L2 semantic commit / contextual commit on live OCR immediately (catches spoofed ElementName).
        bool liveIsCommit = liveLevel == "L2" && !liveReason.StartsWith("L2_BLIND_ACTION", StringComparison.Ordinal);
        bool claimedIsCommit = claimedLevel == "L2" && !claimedReason.StartsWith("L2_BLIND_ACTION", StringComparison.Ordinal);
        if ((liveIsCommit || claimedIsCommit) && !req.Approved)
        {
            string why = liveIsCommit ? $"[DaemonLiveOCR='{liveOcrText}'] {liveReason}" : claimedReason;
            return new ActionResult(false, "HALTED_L2_CONFIRM_REQUIRED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), why);
        }

        // 3. C2 Hardening: Multi-signal v2 visual patch fingerprint verification (aborts mutated patches cleanly with TOCTOU_VISUAL_DRIFTED).
        string livePatchHash = ComputePatchFingerprint(preBgra, imgW, imgH, localX, localY, localW, localH);
        if (!string.IsNullOrWhiteSpace(req.ExpectedPatchHash))
        {
            double bestSim = 0.0;
            int[] offsets = { 0, -2, 2 };
            foreach (int dy in offsets)
            {
                foreach (int dx in offsets)
                {
                    string candHash = ComputePatchFingerprint(preBgra, imgW, imgH, localX + dx, localY + dy, localW, localH);
                    double sim = ComputeHashSimilarity(req.ExpectedPatchHash, candHash);
                    if (sim > bestSim)
                        bestSim = sim;
                }
            }
            if (bestSim < 0.85)
            {
                return new ActionResult(
                    false,
                    "TOCTOU_VISUAL_DRIFTED",
                    req.ExpectedPatchHash,
                    livePatchHash,
                    Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    $"Visual patch drifted (sim={bestSim:F2} < 0.85). Re-snapshot with --vision required.");
            }
        }

        // 4. If client claimed a specific VisionButton label, verify daemon live OCR agrees (anti-spoof & anti-drift).
        if (!string.IsNullOrEmpty(claimedName) && !string.IsNullOrEmpty(liveOcrText) && !OcrTextMatchesClaimed(claimedName, liveOcrText))
        {
            return new ActionResult(
                false,
                "TOCTOU_VISUAL_DRIFTED",
                claimedName,
                liveOcrText,
                Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Daemon live OCR '{liveOcrText}' does not match claimed '{claimedName}'.");
        }

        // 5. Enforce remaining L2 checks (L2_BLIND_ACTION on unlabeled icons, L2_VISION_BLIND_TYPE, etc.).
        if ((liveLevel == "L2" || claimedLevel == "L2") && !req.Approved)
        {
            string why = liveLevel == "L2" ? $"[DaemonLiveOCR='{liveOcrText}'] {liveReason}" : claimedReason;
            return new ActionResult(false, "HALTED_L2_CONFIRM_REQUIRED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2), why);
        }

        SnapshotDto preSnap = UiaService.ScanWindowCached(window);
        string preTreeHash = preSnap.TreeHash;

        // Dispatch non-intrusive client coordinate PostMessage click (zero physical cursor movement)
        int screenCx = (int)Math.Round(req.TargetBounds.X + req.TargetBounds.W * 0.5);
        int screenCy = (int)Math.Round(req.TargetBounds.Y + req.TargetBounds.H * 0.5);
        var pt = new Win32Native.POINT { X = screenCx, Y = screenCy };
        Win32Native.ScreenToClient(hwnd, ref pt);

        IntPtr targetHwnd = hwnd;
        var targetPt = pt;
        IntPtr child = Win32Native.ChildWindowFromPointEx(hwnd, pt, Win32Native.CWP_SKIPINVISIBLE | Win32Native.CWP_SKIPDISABLED);
        if (child != IntPtr.Zero && child != hwnd)
        {
            var childPt = new Win32Native.POINT { X = screenCx, Y = screenCy };
            if (Win32Native.ScreenToClient(child, ref childPt))
            {
                targetHwnd = child;
                targetPt = childPt;
            }
        }

        IntPtr lParam = new IntPtr(((targetPt.Y & 0xFFFF) << 16) | (targetPt.X & 0xFFFF));
        Win32Native.PostMessageW(targetHwnd, Win32Native.WM_MOUSEMOVE, IntPtr.Zero, lParam);
        Win32Native.PostMessageW(targetHwnd, Win32Native.WM_LBUTTONDOWN, new IntPtr(Win32Native.MK_LBUTTON), lParam);
        Win32Native.PostMessageW(targetHwnd, Win32Native.WM_LBUTTONUP, IntPtr.Zero, lParam);

        if (req.Action.Equals("set_value", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(req.Value))
        {
            foreach (char ch in req.Value)
                Win32Native.PostMessageW(targetHwnd, Win32Native.WM_CHAR, new IntPtr(ch), IntPtr.Zero);
        }

        bool sendInputAttempted = false;
        int maxWaitMs = Math.Clamp(req.SettleTimeoutMs, 150, 5000);
        var waitSw = Stopwatch.StartNew();
        SnapshotDto postSnap = preSnap;
        while (waitSw.ElapsedMilliseconds < maxWaitMs)
        {
            Thread.Sleep(35);
            if (!Win32Native.IsWindow(hwnd))
                return new ActionResult(true, "CHANGED", preTreeHash, "WINDOW_CLOSED", Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Window closed after vision action.");

            // M6: Detect owned/child modal dialogs during settle
            if (Win32Native.HasOwnedVisibleModal(hwnd))
            {
                postSnap = UiaService.ScanWindowCached(window);
                return new ActionResult(true, "BLOCKED_MODAL", preTreeHash, postSnap.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), "Modal dialog detected after vision action.", postSnap);
            }

            postSnap = UiaService.ScanWindowCached(window);
            bool uiaChanged = postSnap.TreeHash != preTreeHash;
            bool visChanged = false;
            if (!uiaChanged && TryCaptureWindowBgra(hwnd, out byte[] postBgra, out int pw, out int ph, out _, out _, out _, out _, out _))
            {
                string postGridHash = ComputeWindowGridHash(postBgra, pw, ph);
                visChanged = postGridHash != preGridHash;
            }
            if (uiaChanged || visChanged)
            {
                return new ActionResult(true, "CHANGED", preTreeHash, postSnap.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), null, postSnap);
            }

            // H3: Guarded SendInput fallback ONLY when explicitly requested + RequireForeground + Approved
            if (!sendInputAttempted && waitSw.ElapsedMilliseconds >= 220 &&
                req.AllowSendInputFallback && req.RequireForeground && req.Approved &&
                Win32Native.GetForegroundWindow() == hwnd)
            {
                sendInputAttempted = true;
                Win32Native.SendAbsoluteLeftClick(screenCx, screenCy);
            }
        }

        return new ActionResult(true, "NO_EFFECT", preTreeHash, postSnap.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2), "No UIA or visual change detected after settle timeout.", postSnap);
    }
}
