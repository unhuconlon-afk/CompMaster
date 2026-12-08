using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace CuEngine;

internal static class Win32Native
{
    public const int DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenUser = 1;
    private const int TokenIntegrityLevel = 25;

    public const uint MOD_ALT = 0x0001;
    public const uint MOD_WIN = 0x0008;
    public const uint VK_K = 0x4B;
    public const uint WM_HOTKEY = 0x0312;

    public const uint INPUT_KEYBOARD = 1;
    public const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
    public const uint KEYEVENTF_KEYUP = 0x0002;
    public const uint KEYEVENTF_UNICODE = 0x0004;
    public const uint KEYEVENTF_SCANCODE = 0x0008;
    public const uint MAPVK_VK_TO_VSC_EX = 4;
    public const int SW_RESTORE = 9;
    public const uint GA_ROOT = 2;

    public const uint PW_RENDERFULLCONTENT = 0x00000002;
    public const uint SDDL_REVISION_1 = 1;
    public const uint PIPE_ACCESS_DUPLEX = 0x00000003;
    public const uint FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
    public const uint PIPE_TYPE_MESSAGE = 0x00000004;
    public const uint PIPE_READMODE_MESSAGE = 0x00000002;
    public const uint PIPE_WAIT = 0x00000000;
    public static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

    public const uint SRCCOPY = 0x00CC0020;
    public const uint INPUT_MOUSE = 0;
    public const uint MOUSEEVENTF_MOVE = 0x0001;
    public const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    public const uint MOUSEEVENTF_LEFTUP = 0x0004;
    public const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
    public const uint MOUSEEVENTF_RIGHTUP = 0x0010;
    public const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
    public const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
    public const uint MOUSEEVENTF_WHEEL = 0x0800;
    public const uint MOUSEEVENTF_HWHEEL = 0x01000;
    public const uint MOUSEEVENTF_VIRTUALDESK = 0x4000;
    public const uint MOUSEEVENTF_ABSOLUTE = 0x8000;
    public const int VK_LBUTTON = 0x01;
    public const int VK_RBUTTON = 0x02;
    public const int VK_MBUTTON = 0x04;

    public const uint WM_MOUSEMOVE = 0x0200;
    public const uint WM_LBUTTONDOWN = 0x0201;
    public const uint WM_LBUTTONUP = 0x0202;
    public const uint WM_LBUTTONDBLCLK = 0x0203;
    public const uint WM_RBUTTONDOWN = 0x0204;
    public const uint WM_RBUTTONUP = 0x0205;
    public const uint WM_MBUTTONDOWN = 0x0207;
    public const uint WM_MBUTTONUP = 0x0208;
    public const uint WM_MOUSEWHEEL = 0x020A;
    public const uint WM_SETFOCUS = 0x0007;
    public const uint WM_KEYDOWN = 0x0100;
    public const uint WM_KEYUP = 0x0101;
    public const uint WM_CHAR = 0x0102;
    public const uint WM_SYSKEYDOWN = 0x0104;
    public const uint WM_SYSKEYUP = 0x0105;
    public const uint MK_LBUTTON = 0x0001;
    public const uint MK_RBUTTON = 0x0002;
    public const uint MK_MBUTTON = 0x0010;
    public const uint CWP_SKIPINVISIBLE = 0x0001;
    public const uint CWP_SKIPDISABLED = 0x0002;

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct BITMAPINFOHEADER
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct BITMAPINFO
    {
        public BITMAPINFOHEADER bmiHeader;
        public uint bmiColors;
    }

    [ComImport]
    [Guid("3628E81B-3CAC-4C60-B7F4-23CE0E0C3356")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IGraphicsCaptureItemInterop
    {
        [PreserveSig]
        int CreateForWindow([In] IntPtr window, [In] ref Guid iid, out IntPtr result);

        [PreserveSig]
        int CreateForMonitor([In] IntPtr monitor, [In] ref Guid iid, out IntPtr result);
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MSG
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int pt_x;
        public int pt_y;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_MANDATORY_LABEL
    {
        public SID_AND_ATTRIBUTES Label;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

    [DllImport("user32.dll")]
    private static extern IntPtr GetThreadDpiAwarenessContext();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AreDpiAwarenessContextsEqual(IntPtr dpiContextA, IntPtr dpiContextB);

    [DllImport("user32.dll")]
    public static extern uint GetDpiForWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    public static extern uint GetDpiForSystem();

    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint lpdwProcessId);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ScreenToClient(IntPtr hWnd, ref POINT lpPoint);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ClientToScreen(IntPtr hWnd, ref POINT lpPoint);

    [DllImport("user32.dll")]
    public static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll")]
    public static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWindowEnabled(IntPtr hWnd);

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextLengthW(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextW(IntPtr hWnd, System.Text.StringBuilder lpString, int nMaxCount);

    public static string SafeGetWindowText(IntPtr hwnd)
    {
        try
        {
            int len = GetWindowTextLengthW(hwnd);
            if (len <= 0) return string.Empty;
            var sb = new System.Text.StringBuilder(len + 2);
            GetWindowTextW(hwnd, sb, sb.Capacity);
            return sb.ToString();
        }
        catch
        {
            return string.Empty;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MOUSEINPUT
    {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KEYBDINPUT
    {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct HARDWAREINPUT
    {
        public uint uMsg;
        public ushort wParamL;
        public ushort wParamH;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct INPUTUNION
    {
        [FieldOffset(0)]
        public MOUSEINPUT mi;
        [FieldOffset(0)]
        public KEYBDINPUT ki;
        [FieldOffset(0)]
        public HARDWAREINPUT hi;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct INPUT
    {
        public uint type;
        public INPUTUNION U;
    }

    [DllImport("user32.dll", SetLastError = true)]
    public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

    [DllImport("user32.dll")]
    public static extern uint MapVirtualKeyExW(uint uCode, uint uMapType, IntPtr dwhkl);

    [DllImport("user32.dll")]
    public static extern IntPtr GetKeyboardLayout(uint idThread);

    [DllImport("user32.dll")]
    public static extern short GetAsyncKeyState(int vKey);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool BringWindowToTop(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    public static extern IntPtr GetAncestor(IntPtr hwnd, uint gaFlags);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, [MarshalAs(UnmanagedType.Bool)] bool fAttach);

    [DllImport("kernel32.dll")]
    public static extern uint GetCurrentThreadId();

    public static int GetClientTopOffset(IntPtr hwnd, RECT winRect)
    {
        var origin = new POINT { X = 0, Y = 0 };
        if (ClientToScreen(hwnd, ref origin))
        {
            int delta = origin.Y - winRect.Top;
            if (delta >= 0 && delta <= 120)
                return delta;
        }
        return 0;
    }

    public static bool HasOwnedVisibleModal(IntPtr ownerHwnd)
    {
        bool found = false;
        EnumWindows((h, _) =>
        {
            if (h != ownerHwnd && IsWindowVisible(h) && GetWindow(h, 4 /* GW_OWNER */) == ownerHwnd)
            {
                found = true;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found || !IsWindowEnabled(ownerHwnd);
    }

    [DllImport("user32.dll")]
    public static extern IntPtr WindowFromPoint(POINT Point);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetCursorPos(out POINT lpPoint);

    public static (int NormX, int NormY) NormalizeVirtualDesktopPoint(int screenX, int screenY)
    {
        int smX = Math.Max(2, GetSystemMetrics(78 /* SM_CXVIRTUALSCREEN */));
        int smY = Math.Max(2, GetSystemMetrics(79 /* SM_CYVIRTUALSCREEN */));
        int vx = GetSystemMetrics(76 /* SM_XVIRTUALSCREEN */);
        int vy = GetSystemMetrics(77 /* SM_YVIRTUALSCREEN */);
        int normX = Math.Clamp((int)Math.Round(((screenX - vx) * 65535.0) / Math.Max(1, smX - 1)), 0, 65535);
        int normY = Math.Clamp((int)Math.Round(((screenY - vy) * 65535.0) / Math.Max(1, smY - 1)), 0, 65535);
        return (normX, normY);
    }

    public static void ReleaseMouseButtonsSafely()
    {
        var ups = new List<INPUT>(3);
        if ((GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0)
            ups.Add(new INPUT { type = INPUT_MOUSE, U = new INPUTUNION { mi = new MOUSEINPUT { dwFlags = MOUSEEVENTF_LEFTUP } } });
        if ((GetAsyncKeyState(VK_RBUTTON) & 0x8000) != 0)
            ups.Add(new INPUT { type = INPUT_MOUSE, U = new INPUTUNION { mi = new MOUSEINPUT { dwFlags = MOUSEEVENTF_RIGHTUP } } });
        if ((GetAsyncKeyState(VK_MBUTTON) & 0x8000) != 0)
            ups.Add(new INPUT { type = INPUT_MOUSE, U = new INPUTUNION { mi = new MOUSEINPUT { dwFlags = MOUSEEVENTF_MIDDLEUP } } });
        if (ups.Count > 0)
        {
            var arr = ups.ToArray();
            SendInput((uint)arr.Length, arr, Marshal.SizeOf<INPUT>());
        }
    }

    public static bool SendAbsoluteLeftClick(int screenX, int screenY)
    {
        var (normX, normY) = NormalizeVirtualDesktopPoint(screenX, screenY);
        var inputs = new INPUT[3];
        inputs[0].type = INPUT_MOUSE;
        inputs[0].U.mi = new MOUSEINPUT { dx = normX, dy = normY, dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK };
        inputs[1].type = INPUT_MOUSE;
        inputs[1].U.mi = new MOUSEINPUT { dx = normX, dy = normY, dwFlags = MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK };
        inputs[2].type = INPUT_MOUSE;
        inputs[2].U.mi = new MOUSEINPUT { dx = normX, dy = normY, dwFlags = MOUSEEVENTF_LEFTUP | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK };
        return SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<INPUT>()) == inputs.Length;
    }

    [DllImport("user32.dll")]
    public static extern IntPtr ChildWindowFromPointEx(IntPtr hwndParent, POINT pt, uint flags);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool PostMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll", SetLastError = true)]
    public static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteDC(IntPtr hdc);

    [DllImport("gdi32.dll", SetLastError = true)]
    public static extern IntPtr CreateDIBSection(IntPtr hdc, ref BITMAPINFO pbmi, uint usage, out IntPtr ppvBits, IntPtr hSection, uint offset);

    [DllImport("gdi32.dll", SetLastError = true)]
    public static extern IntPtr SelectObject(IntPtr hdc, IntPtr h);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteObject(IntPtr ho);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool BitBlt(IntPtr hdc, int x, int y, int cx, int cy, IntPtr hdcSrc, int x1, int y1, uint rop);

    [DllImport("combase.dll", CharSet = CharSet.Unicode)]
    private static extern int WindowsCreateString(string sourceString, int length, out IntPtr hstring);

    [DllImport("combase.dll")]
    private static extern int WindowsDeleteString(IntPtr hstring);

    [DllImport("combase.dll")]
    private static extern int RoGetActivationFactory(IntPtr activatableClassId, [In] ref Guid iid, out IntPtr factory);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool PeekMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax, uint wRemoveMsg);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateNamedPipeW(
        string lpName,
        uint dwOpenMode,
        uint dwPipeMode,
        uint nMaxInstances,
        uint nOutBufferSize,
        uint nInBufferSize,
        uint nDefaultTimeOut,
        ref SECURITY_ATTRIBUTES lpSecurityAttributes);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string StringSecurityDescriptor,
        uint StringRevision,
        out IntPtr SecurityDescriptor,
        out uint SecurityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        IntPtr TokenHandle,
        int TokenInformationClass,
        IntPtr TokenInformation,
        int TokenInformationLength,
        out int ReturnLength);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertSidToStringSidW(IntPtr pSid, out IntPtr strSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr GetSidSubAuthorityCount(IntPtr pSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr GetSidSubAuthority(IntPtr pSid, uint nSubAuthority);

    public static bool IsPerMonitorDpiV2()
    {
        try
        {
            return AreDpiAwarenessContextsEqual(
                GetThreadDpiAwarenessContext(),
                new IntPtr(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
        }
        catch
        {
            return false;
        }
    }

    public static bool EnablePerMonitorDpiV2()
    {
        try
        {
            if (IsPerMonitorDpiV2())
                return true;
            if (SetProcessDpiAwarenessContext(new IntPtr(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)))
                return true;
            return IsPerMonitorDpiV2();
        }
        catch
        {
            return IsPerMonitorDpiV2();
        }
    }

    public static string? GetCurrentUserSidString()
    {
        if (!OpenProcessToken(Process.GetCurrentProcess().Handle, TOKEN_QUERY, out IntPtr hToken))
            return null;
        try
        {
            GetTokenInformation(hToken, TokenUser, IntPtr.Zero, 0, out int len);
            if (len <= 0)
                return null;
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                if (!GetTokenInformation(hToken, TokenUser, buf, len, out _))
                    return null;
                IntPtr sidPtr = Marshal.ReadIntPtr(buf);
                if (!ConvertSidToStringSidW(sidPtr, out IntPtr strPtr) || strPtr == IntPtr.Zero)
                    return null;
                try
                {
                    return Marshal.PtrToStringUni(strPtr);
                }
                finally
                {
                    LocalFree(strPtr);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        finally
        {
            CloseHandle(hToken);
        }
    }

    public static IntPtr CreateLowIntegrityNamedPipeHandle(
        string fullPipePath,
        out string? diagnostic,
        out int lastError,
        bool firstInstance = false)
    {
        // Allows SYSTEM, Administrators, current User SID only (no broad Authenticated Users AU),
        // AppContainer packages read/write, and Low-Integrity sandbox clients (ML;;NW;;;LW).
        string? userSid = GetCurrentUserSidString();
        string userAce = !string.IsNullOrEmpty(userSid) ? $"(A;;GA;;;{userSid})" : "(A;;GA;;;OW)";
        string sddl = $"D:(A;;GA;;;SY)(A;;GA;;;BA){userAce}(A;;GRGW;;;AC)S:(ML;;NW;;;LW)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, out IntPtr pSd, out _))
        {
            lastError = Marshal.GetLastWin32Error();
            diagnostic = $"ConvertStringSecurityDescriptor failed: {lastError}";
            return INVALID_HANDLE_VALUE;
        }
        try
        {
            var sa = new SECURITY_ATTRIBUTES
            {
                nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
                lpSecurityDescriptor = pSd,
                bInheritHandle = false
            };
            uint openMode = PIPE_ACCESS_DUPLEX | (firstInstance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0u);
            IntPtr hPipe = CreateNamedPipeW(
                fullPipePath,
                openMode,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                16,
                65536,
                65536,
                0,
                ref sa);
            lastError = hPipe == INVALID_HANDLE_VALUE ? Marshal.GetLastWin32Error() : 0;
            diagnostic = hPipe == INVALID_HANDLE_VALUE ? $"CreateNamedPipeW failed: {lastError}" : null;
            return hPipe;
        }
        finally
        {
            LocalFree(pSd);
        }
    }

    private static readonly ConcurrentDictionary<int, string> s_processNameCache = new();
    private static readonly ConcurrentDictionary<int, int> s_processIntegrityCache = new();

    public static int GetProcessIntegrityRid(int pid)
    {
        if (pid <= 0) return -1;
        return s_processIntegrityCache.GetOrAdd(pid, p =>
        {
            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)p);
            if (hProc == IntPtr.Zero)
            {
                return 0x4000;
            }
            try
            {
                if (!OpenProcessToken(hProc, TOKEN_QUERY, out IntPtr hToken))
                    return 0x4000;
                try
                {
                    GetTokenInformation(hToken, TokenIntegrityLevel, IntPtr.Zero, 0, out int len);
                    if (len <= 0) return -1;
                    IntPtr buf = Marshal.AllocHGlobal(len);
                    try
                    {
                        if (!GetTokenInformation(hToken, TokenIntegrityLevel, buf, len, out _))
                            return -1;
                        var tml = Marshal.PtrToStructure<TOKEN_MANDATORY_LABEL>(buf);
                        IntPtr countPtr = GetSidSubAuthorityCount(tml.Label.Sid);
                        byte count = Marshal.ReadByte(countPtr);
                        if (count == 0) return -1;
                        IntPtr ridPtr = GetSidSubAuthority(tml.Label.Sid, (uint)(count - 1));
                        return Marshal.ReadInt32(ridPtr);
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(buf);
                    }
                }
                finally
                {
                    CloseHandle(hToken);
                }
            }
            finally
            {
                CloseHandle(hProc);
            }
        });
    }

    public static string IntegrityRidToName(int rid)
    {
        if (rid < 0) return "Unknown";
        if (rid < 0x2000) return "Low";
        if (rid < 0x3000) return "Medium";
        if (rid < 0x4000) return "High";
        return "System";
    }

    public static int GetCurrentIntegrityRid()
    {
        return GetProcessIntegrityRid(Process.GetCurrentProcess().Id);
    }

    public static string SafeGetProcessName(int pid)
    {
        if (pid <= 0) return "unknown.exe";
        return s_processNameCache.GetOrAdd(pid, p =>
        {
            try
            {
                using var proc = Process.GetProcessById(p);
                return proc.ProcessName + ".exe";
            }
            catch
            {
                return "unknown.exe";
            }
        });
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int PutIsBorderRequiredDelegate(IntPtr thisPtr, byte value);

    private static readonly Guid IID_IGraphicsCaptureItem = new("79C3F95B-31F7-4EC2-A464-632EF5D30760");
    private static readonly Guid IID_IGraphicsCaptureSession3 = new("F2CDD966-22AE-5EA1-9596-3A289344C3BE");

    /// <summary>
    /// Attempts to configure Windows.Graphics.Capture session IsBorderRequired = false via WinRT COM vtable (IGraphicsCaptureSession3).
    /// </summary>
    public static bool TrySetWgcBorderless(IntPtr sessionPtr)
    {
        if (sessionPtr == IntPtr.Zero) return false;
        IntPtr session3Ptr = IntPtr.Zero;
        try
        {
            Guid iid = IID_IGraphicsCaptureSession3;
            int hr = Marshal.QueryInterface(sessionPtr, in iid, out session3Ptr);
            if (hr != 0 || session3Ptr == IntPtr.Zero) return false;
            IntPtr vtable = Marshal.ReadIntPtr(session3Ptr);
            IntPtr fnPtr = Marshal.ReadIntPtr(vtable, 7 * IntPtr.Size);
            var putBorder = Marshal.GetDelegateForFunctionPointer<PutIsBorderRequiredDelegate>(fnPtr);
            return putBorder(session3Ptr, 0) == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (session3Ptr != IntPtr.Zero)
                Marshal.Release(session3Ptr);
        }
    }

    public static bool GetWinRtActivationFactory(string classId, Guid iid, out IntPtr factoryPtr, out string? diagnostic)
    {
        factoryPtr = IntPtr.Zero;
        diagnostic = null;
        IntPtr hClass = IntPtr.Zero;
        try
        {
            if (WindowsCreateString(classId, classId.Length, out hClass) != 0 || hClass == IntPtr.Zero)
            {
                diagnostic = "WindowsCreateString failed";
                return false;
            }
            Guid localIid = iid;
            int hr = RoGetActivationFactory(hClass, ref localIid, out factoryPtr);
            if (hr == 0 && factoryPtr != IntPtr.Zero)
                return true;
            diagnostic = $"RoGetActivationFactory({classId}) hr=0x{hr:X8}";
            return false;
        }
        catch (Exception ex)
        {
            diagnostic = ex.Message;
            return false;
        }
        finally
        {
            if (hClass != IntPtr.Zero) WindowsDeleteString(hClass);
        }
    }

    public static bool CreateWgcCaptureItemForHwnd(IntPtr hwnd, out IntPtr itemPtr, out string? diagnostic)
    {
        itemPtr = IntPtr.Zero;
        diagnostic = null;
        if (hwnd == IntPtr.Zero) return false;
        IntPtr factoryPtr = IntPtr.Zero;
        try
        {
            if (!GetWinRtActivationFactory("Windows.Graphics.Capture.GraphicsCaptureItem", typeof(IGraphicsCaptureItemInterop).GUID, out factoryPtr, out diagnostic))
                return false;
            var interop = (IGraphicsCaptureItemInterop)Marshal.GetObjectForIUnknown(factoryPtr);
            Guid itemIid = IID_IGraphicsCaptureItem;
            int hrItem = interop.CreateForWindow(hwnd, ref itemIid, out itemPtr);
            if (hrItem == 0 && itemPtr != IntPtr.Zero)
                return true;
            diagnostic = $"CreateForWindow hr=0x{hrItem:X8}";
            return false;
        }
        catch (Exception ex)
        {
            diagnostic = ex.Message;
            return false;
        }
        finally
        {
            if (factoryPtr != IntPtr.Zero) Marshal.Release(factoryPtr);
        }
    }

    /// <summary>
    /// Probes WinRT IGraphicsCaptureItemInterop for the given HWND to verify Windows.Graphics.Capture availability.
    /// </summary>
    public static bool ProbeWgcCaptureItemForHwnd(IntPtr hwnd, out string? diagnostic)
    {
        if (CreateWgcCaptureItemForHwnd(hwnd, out IntPtr itemPtr, out diagnostic))
        {
            if (itemPtr != IntPtr.Zero) Marshal.Release(itemPtr);
            return true;
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Phase 5: PiP Isolation (Win32 Job Objects, Desktop Probe & DWM Thumbnail)
    // -------------------------------------------------------------------------
    public const int JobObjectExtendedLimitInformation = 9;
    public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    public const uint GENERIC_ALL_ACCESS = 0x10000000;
    public const uint DWM_TNP_RECTDESTINATION = 0x00000001;
    public const uint DWM_TNP_OPACITY = 0x00000004;
    public const uint DWM_TNP_VISIBLE = 0x00000008;
    public const uint DWM_TNP_SOURCECLIENTAREAONLY = 0x00000010;

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DWM_THUMBNAIL_PROPERTIES
    {
        public uint dwFlags;
        public RECT rcDestination;
        public RECT rcSource;
        public byte opacity;
        [MarshalAs(UnmanagedType.Bool)]
        public bool fVisible;
        [MarshalAs(UnmanagedType.Bool)]
        public bool fSourceClientAreaOnly;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetInformationJobObject(
        IntPtr hJob,
        int JobObjectInfoClass,
        ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo,
        uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateDesktopW(
        string lpszDesktop,
        IntPtr lpszDevice,
        IntPtr pDevmode,
        uint dwFlags,
        uint dwDesiredAccess,
        IntPtr lpsa);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("dwmapi.dll")]
    public static extern int DwmRegisterThumbnail(IntPtr hwndDestination, IntPtr hwndSource, out IntPtr phThumbnailId);

    [DllImport("dwmapi.dll")]
    public static extern int DwmUnregisterThumbnail(IntPtr hThumbnailId);

    [DllImport("dwmapi.dll")]
    public static extern int DwmUpdateThumbnailProperties(IntPtr hThumbnailId, ref DWM_THUMBNAIL_PROPERTIES ptnProperties);

    public static bool ProbeSecondaryDesktopCreation(out string diagnostic)
    {
        IntPtr hDesk = IntPtr.Zero;
        try
        {
            string name = $"CuPipProbe_{Guid.NewGuid():N}"[..24];
            hDesk = CreateDesktopW(name, IntPtr.Zero, IntPtr.Zero, 0, GENERIC_ALL_ACCESS, IntPtr.Zero);
            if (hDesk != IntPtr.Zero)
            {
                diagnostic = "CreateDesktopW succeeded.";
                return true;
            }
            int err = Marshal.GetLastWin32Error();
            diagnostic = $"CreateDesktopW denied/failed (win32={err}); using job_window_fence.";
            return false;
        }
        catch (Exception ex)
        {
            diagnostic = ex.Message;
            return false;
        }
        finally
        {
            if (hDesk != IntPtr.Zero)
                CloseDesktop(hDesk);
        }
    }
}
