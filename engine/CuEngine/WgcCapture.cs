using System.Diagnostics;
using System.Runtime.InteropServices;

namespace CuEngine;

/// <summary>
/// Full Windows.Graphics.Capture (WGC) pipeline using raw WinRT/D3D11 COM vtable interop
/// (no WinSDK NuGet package required). Creates a D3D11 device, Direct3D11CaptureFramePool,
/// GraphicsCaptureSession with IsBorderRequired=false (IGraphicsCaptureSession3), reads back
/// a staging ID3D11Texture2D to BGRA, and cleanly reports diagnostic HRESULTs when sandbox
/// Low-Integrity isolation blocks CreateForWindow (e.g. 0x80070005 E_ACCESSDENIED).
/// </summary>
internal static class WgcCapture
{
    private const uint D3D11_CREATE_DEVICE_BGRA_SUPPORT = 0x20;
    private const uint D3D11_SDK_VERSION = 7;
    private const int D3D_DRIVER_TYPE_HARDWARE = 1;
    private const int D3D_DRIVER_TYPE_WARP = 5;
    private const int DirectXPixelFormat_B8G8R8A8UIntNormalized = 87;
    private const uint D3D11_USAGE_STAGING = 3;
    private const uint D3D11_CPU_ACCESS_READ = 0x20000;
    private const uint D3D11_MAP_READ = 1;

    private static readonly Guid IID_IDXGIDevice = new("54EC77FA-1377-44E6-8C32-88FD5F44C84C");
    private static readonly Guid IID_IGraphicsCaptureItem = new("79C3F95B-31F7-4EC2-A464-632EF5D30760");
    private static readonly Guid IID_IDirect3D11CaptureFramePoolStatics2 = new("589B103F-6BBC-5DF5-A991-02E28B3B66D5");
    private static readonly Guid IID_IDirect3DDxgiInterfaceAccess = new("A9B3D012-3DF2-4EE3-B8D1-8695F457D3C1");
    private static readonly Guid IID_ID3D11Texture2D = new("6F15AAF2-D208-4E89-9AB4-489535D34F9C");
    private static readonly Guid IID_IClosable = new("30D5A829-7FA4-4026-83BB-D75BAE4EA99E");

    [StructLayout(LayoutKind.Sequential)]
    private struct SizeInt32
    {
        public int Width;
        public int Height;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct D3D11_TEXTURE2D_DESC
    {
        public uint Width;
        public uint Height;
        public uint MipLevels;
        public uint ArraySize;
        public uint Format;
        public uint SampleCount;
        public uint SampleQuality;
        public uint Usage;
        public uint BindFlags;
        public uint CPUAccessFlags;
        public uint MiscFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct D3D11_MAPPED_SUBRESOURCE
    {
        public IntPtr pData;
        public uint RowPitch;
        public uint DepthPitch;
    }

    [DllImport("d3d11.dll")]
    private static extern int D3D11CreateDevice(
        IntPtr pAdapter, int driverType, IntPtr software, uint flags,
        IntPtr pFeatureLevels, uint featureLevels, uint sdkVersion,
        out IntPtr ppDevice, out int pFeatureLevel, out IntPtr ppImmediateContext);

    [DllImport("d3d11.dll")]
    private static extern int CreateDirect3D11DeviceFromDXGIDevice(IntPtr dxgiDevice, out IntPtr graphicsDevice);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int CreateFreeThreadedDelegate(IntPtr thisPtr, IntPtr device, int pixelFormat, int numberOfBuffers, SizeInt32 size, out IntPtr framePool);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int CreateCaptureSessionDelegate(IntPtr thisPtr, IntPtr item, out IntPtr session);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int TryGetNextFrameDelegate(IntPtr thisPtr, out IntPtr frame);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int StartCaptureDelegate(IntPtr thisPtr);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetSurfaceDelegate(IntPtr thisPtr, out IntPtr surface);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetDxgiInterfaceDelegate(IntPtr thisPtr, ref Guid iid, out IntPtr obj);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate void TextureGetDescDelegate(IntPtr thisPtr, out D3D11_TEXTURE2D_DESC desc);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int CreateTexture2DDelegate(IntPtr thisPtr, ref D3D11_TEXTURE2D_DESC desc, IntPtr initialData, out IntPtr texture);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate void CopyResourceDelegate(IntPtr thisPtr, IntPtr dst, IntPtr src);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int MapDelegate(IntPtr thisPtr, IntPtr resource, uint subresource, uint mapType, uint mapFlags, out D3D11_MAPPED_SUBRESOURCE mapped);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate void UnmapDelegate(IntPtr thisPtr, IntPtr resource, uint subresource);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int CloseDelegate(IntPtr thisPtr);

    private static T GetVtableDelegate<T>(IntPtr comPtr, int slot) where T : Delegate
    {
        IntPtr vtable = Marshal.ReadIntPtr(comPtr);
        IntPtr fn = Marshal.ReadIntPtr(vtable, slot * IntPtr.Size);
        return Marshal.GetDelegateForFunctionPointer<T>(fn);
    }

    private static void TryCloseAndRelease(ref IntPtr ptr)
    {
        if (ptr == IntPtr.Zero) return;
        try
        {
            Guid iidClose = IID_IClosable;
            if (Marshal.QueryInterface(ptr, in iidClose, out IntPtr closable) == 0 && closable != IntPtr.Zero)
            {
                try { GetVtableDelegate<CloseDelegate>(closable, 6)(closable); }
                finally { Marshal.Release(closable); }
            }
        }
        catch { }
        try { Marshal.Release(ptr); } catch { }
        ptr = IntPtr.Zero;
    }

    private static void SafeRelease(ref IntPtr ptr)
    {
        if (ptr != IntPtr.Zero)
        {
            try { Marshal.Release(ptr); } catch { }
            ptr = IntPtr.Zero;
        }
    }

    public static bool TryCaptureWindowBgra(
        IntPtr hwnd,
        int width,
        int height,
        out byte[] bgra,
        out bool borderlessApplied,
        out string diagnostic)
    {
        bgra = Array.Empty<byte>();
        borderlessApplied = false;
        diagnostic = string.Empty;

        if (hwnd == IntPtr.Zero || width <= 0 || height <= 0)
        {
            diagnostic = "Invalid HWND or dimensions";
            return false;
        }

        IntPtr itemPtr = IntPtr.Zero;
        IntPtr d3dDev = IntPtr.Zero;
        IntPtr d3dCtx = IntPtr.Zero;
        IntPtr dxgiDev = IntPtr.Zero;
        IntPtr winrtDev = IntPtr.Zero;
        IntPtr poolStatics = IntPtr.Zero;
        IntPtr poolPtr = IntPtr.Zero;
        IntPtr sessionPtr = IntPtr.Zero;
        IntPtr framePtr = IntPtr.Zero;
        IntPtr surfacePtr = IntPtr.Zero;
        IntPtr accessPtr = IntPtr.Zero;
        IntPtr srcTex = IntPtr.Zero;
        IntPtr stagingTex = IntPtr.Zero;

        try
        {
            // 1. Create GraphicsCaptureItem for target HWND
            if (!Win32Native.CreateWgcCaptureItemForHwnd(hwnd, out itemPtr, out string? itemDiag))
            {
                diagnostic = itemDiag ?? "CreateForWindow failed";
                return false;
            }

            // 2. Create D3D11 device (Hardware -> WARP fallback) and WinRT IDirect3DDevice
            int hr = D3D11CreateDevice(IntPtr.Zero, D3D_DRIVER_TYPE_HARDWARE, IntPtr.Zero, D3D11_CREATE_DEVICE_BGRA_SUPPORT, IntPtr.Zero, 0, D3D11_SDK_VERSION, out d3dDev, out _, out d3dCtx);
            if (hr != 0)
                hr = D3D11CreateDevice(IntPtr.Zero, D3D_DRIVER_TYPE_WARP, IntPtr.Zero, D3D11_CREATE_DEVICE_BGRA_SUPPORT, IntPtr.Zero, 0, D3D11_SDK_VERSION, out d3dDev, out _, out d3dCtx);
            if (hr != 0 || d3dDev == IntPtr.Zero || d3dCtx == IntPtr.Zero)
            {
                diagnostic = $"D3D11CreateDevice hr=0x{hr:X8}";
                return false;
            }

            Guid dxgiIid = IID_IDXGIDevice;
            hr = Marshal.QueryInterface(d3dDev, in dxgiIid, out dxgiDev);
            if (hr != 0 || dxgiDev == IntPtr.Zero)
            {
                diagnostic = $"QI IDXGIDevice hr=0x{hr:X8}";
                return false;
            }

            hr = CreateDirect3D11DeviceFromDXGIDevice(dxgiDev, out winrtDev);
            if (hr != 0 || winrtDev == IntPtr.Zero)
            {
                diagnostic = $"CreateDirect3D11DeviceFromDXGIDevice hr=0x{hr:X8}";
                return false;
            }

            // 3. Create Direct3D11CaptureFramePool via CreateFreeThreaded (IGraphicsCaptureFramePoolStatics2 slot 6)
            if (!Win32Native.GetWinRtActivationFactory("Windows.Graphics.Capture.Direct3D11CaptureFramePool", IID_IDirect3D11CaptureFramePoolStatics2, out poolStatics, out string? facDiag))
            {
                diagnostic = facDiag ?? "FramePoolStatics2 failed";
                return false;
            }

            var createPool = GetVtableDelegate<CreateFreeThreadedDelegate>(poolStatics, 6);
            hr = createPool(poolStatics, winrtDev, DirectXPixelFormat_B8G8R8A8UIntNormalized, 1, new SizeInt32 { Width = width, Height = height }, out poolPtr);
            if (hr != 0 || poolPtr == IntPtr.Zero)
            {
                diagnostic = $"CreateFreeThreaded hr=0x{hr:X8}";
                return false;
            }

            // 4. CreateCaptureSession (slot 10) + set IsBorderRequired = false via IGraphicsCaptureSession3
            var createSession = GetVtableDelegate<CreateCaptureSessionDelegate>(poolPtr, 10);
            hr = createSession(poolPtr, itemPtr, out sessionPtr);
            if (hr != 0 || sessionPtr == IntPtr.Zero)
            {
                diagnostic = $"CreateCaptureSession hr=0x{hr:X8}";
                return false;
            }

            borderlessApplied = Win32Native.TrySetWgcBorderless(sessionPtr);

            var startCapture = GetVtableDelegate<StartCaptureDelegate>(sessionPtr, 6);
            hr = startCapture(sessionPtr);
            if (hr != 0)
            {
                diagnostic = $"StartCapture hr=0x{hr:X8}";
                return false;
            }

            // 5. Poll TryGetNextFrame (slot 7) up to 90ms
            var tryGetFrame = GetVtableDelegate<TryGetNextFrameDelegate>(poolPtr, 7);
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < 90)
            {
                hr = tryGetFrame(poolPtr, out framePtr);
                if (hr == 0 && framePtr != IntPtr.Zero)
                    break;
                Thread.Sleep(10);
            }
            if (framePtr == IntPtr.Zero)
            {
                diagnostic = "TryGetNextFrame timeout (90ms)";
                return false;
            }

            // 6. Surface -> IDirect3DDxgiInterfaceAccess -> ID3D11Texture2D -> Staging readback
            hr = GetVtableDelegate<GetSurfaceDelegate>(framePtr, 6)(framePtr, out surfacePtr);
            if (hr != 0 || surfacePtr == IntPtr.Zero)
            {
                diagnostic = $"get_Surface hr=0x{hr:X8}";
                return false;
            }

            Guid accessIid = IID_IDirect3DDxgiInterfaceAccess;
            hr = Marshal.QueryInterface(surfacePtr, in accessIid, out accessPtr);
            if (hr != 0 || accessPtr == IntPtr.Zero)
            {
                diagnostic = $"QI IDirect3DDxgiInterfaceAccess hr=0x{hr:X8}";
                return false;
            }

            Guid texIid = IID_ID3D11Texture2D;
            hr = GetVtableDelegate<GetDxgiInterfaceDelegate>(accessPtr, 3)(accessPtr, ref texIid, out srcTex);
            if (hr != 0 || srcTex == IntPtr.Zero)
            {
                diagnostic = $"GetInterface(ID3D11Texture2D) hr=0x{hr:X8}";
                return false;
            }

            GetVtableDelegate<TextureGetDescDelegate>(srcTex, 10)(srcTex, out var srcDesc);
            var stDesc = srcDesc;
            stDesc.Usage = D3D11_USAGE_STAGING;
            stDesc.BindFlags = 0;
            stDesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            stDesc.MiscFlags = 0;

            hr = GetVtableDelegate<CreateTexture2DDelegate>(d3dDev, 5)(d3dDev, ref stDesc, IntPtr.Zero, out stagingTex);
            if (hr != 0 || stagingTex == IntPtr.Zero)
            {
                diagnostic = $"CreateTexture2D staging hr=0x{hr:X8}";
                return false;
            }

            GetVtableDelegate<CopyResourceDelegate>(d3dCtx, 47)(d3dCtx, stagingTex, srcTex);
            hr = GetVtableDelegate<MapDelegate>(d3dCtx, 14)(d3dCtx, stagingTex, 0, D3D11_MAP_READ, 0, out var mapped);
            if (hr != 0 || mapped.pData == IntPtr.Zero)
            {
                diagnostic = $"Map staging hr=0x{hr:X8}";
                return false;
            }

            try
            {
                int copyW = Math.Min(width, (int)stDesc.Width);
                int copyH = Math.Min(height, (int)stDesc.Height);
                byte[] pixels = new byte[width * height * 4];
                int rowBytes = copyW * 4;
                for (int y = 0; y < copyH; y++)
                {
                    IntPtr srcRow = IntPtr.Add(mapped.pData, (int)(y * mapped.RowPitch));
                    Marshal.Copy(srcRow, pixels, y * width * 4, rowBytes);
                }
                bgra = pixels;
                diagnostic = borderlessApplied ? "OK(IsBorderRequired=false)" : "OK(border_default)";
                return true;
            }
            finally
            {
                GetVtableDelegate<UnmapDelegate>(d3dCtx, 15)(d3dCtx, stagingTex, 0);
            }
        }
        catch (Exception ex)
        {
            diagnostic = ex.Message;
            return false;
        }
        finally
        {
            SafeRelease(ref stagingTex);
            SafeRelease(ref srcTex);
            SafeRelease(ref accessPtr);
            SafeRelease(ref surfacePtr);
            TryCloseAndRelease(ref framePtr);
            TryCloseAndRelease(ref sessionPtr);
            TryCloseAndRelease(ref poolPtr);
            SafeRelease(ref poolStatics);
            SafeRelease(ref winrtDev);
            SafeRelease(ref dxgiDev);
            SafeRelease(ref d3dCtx);
            SafeRelease(ref d3dDev);
            SafeRelease(ref itemPtr);
        }
    }
}
