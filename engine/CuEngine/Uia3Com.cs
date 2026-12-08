using System.Runtime.InteropServices;

namespace CuEngine;

/// <summary>
/// Direct COM UIA3 (CUIAutomation8 / IUIAutomation) scanner using verified vtable slots
/// from uiautomationclient.h so Phase 0 can benchmark MTA vs STA COM apartments directly.
/// </summary>
internal static class Uia3Com
{
    private static readonly Guid CLSID_CUIAutomation8 = new("E22AD333-B25F-460C-83D0-0581107395C9");
    private static readonly Guid IID_IUIAutomation = new("30CBE57D-D9D0-452A-AB13-7AC5AC4825EE");

    private const uint CLSCTX_INPROC_SERVER = 0x1;
    private const int TreeScope_Element = 0x1;
    private const int TreeScope_Descendants = 0x4;
    private const int AutomationElementMode_None = 0;

    private const int UIA_BoundingRectanglePropertyId = 30001;
    private const int UIA_ControlTypePropertyId = 30003;
    private const int UIA_NamePropertyId = 30005;
    private const int UIA_IsEnabledPropertyId = 30010;
    private const int UIA_AutomationIdPropertyId = 30011;
    private const int UIA_ClassNamePropertyId = 30012;
    private const int UIA_IsOffscreenPropertyId = 30022;

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("ole32.dll")]
    private static extern int CoCreateInstance(
        ref Guid rclsid,
        IntPtr pUnkOuter,
        uint dwClsContext,
        ref Guid riid,
        out IntPtr ppv);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int ElementFromHandleFn(IntPtr self, IntPtr hwnd, out IntPtr element);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int CreateCacheRequestFn(IntPtr self, out IntPtr cacheRequest);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int CreateTrueConditionFn(IntPtr self, out IntPtr condition);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int AddPropertyFn(IntPtr self, int propertyId);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int PutTreeScopeFn(IntPtr self, int scope);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int PutAutomationElementModeFn(IntPtr self, int mode);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int FindAllBuildCacheFn(IntPtr self, int scope, IntPtr condition, IntPtr cacheRequest, out IntPtr foundArray);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetLengthFn(IntPtr self, out int length);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetElementFn(IntPtr self, int index, out IntPtr element);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetIntFn(IntPtr self, out int val);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetBstrFn(IntPtr self, out IntPtr bstr);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetRectFn(IntPtr self, out RECT rect);

    private static T GetSlot<T>(IntPtr comPtr, int slotIndex) where T : Delegate
    {
        IntPtr vtable = Marshal.ReadIntPtr(comPtr);
        IntPtr fnPtr = Marshal.ReadIntPtr(vtable, slotIndex * IntPtr.Size);
        return Marshal.GetDelegateForFunctionPointer<T>(fnPtr);
    }

    private static string ConsumeBstr(IntPtr bstr)
    {
        if (bstr == IntPtr.Zero) return string.Empty;
        try
        {
            return Marshal.PtrToStringBSTR(bstr);
        }
        finally
        {
            Marshal.FreeBSTR(bstr);
        }
    }

    private static string ControlTypeIdToName(int id) => id switch
    {
        50000 => "Button",
        50001 => "Calendar",
        50002 => "CheckBox",
        50003 => "ComboBox",
        50004 => "Edit",
        50005 => "Hyperlink",
        50006 => "Image",
        50007 => "ListItem",
        50008 => "List",
        50009 => "Menu",
        50010 => "MenuBar",
        50011 => "MenuItem",
        50012 => "ProgressBar",
        50013 => "RadioButton",
        50014 => "ScrollBar",
        50015 => "Slider",
        50016 => "Spinner",
        50017 => "StatusBar",
        50018 => "Tab",
        50019 => "TabItem",
        50020 => "Text",
        50021 => "ToolBar",
        50022 => "ToolTip",
        50023 => "Tree",
        50024 => "TreeItem",
        50025 => "Custom",
        50026 => "Group",
        50027 => "Thumb",
        50028 => "DataGrid",
        50029 => "DataItem",
        50030 => "Document",
        50031 => "SplitButton",
        50032 => "Window",
        50033 => "Pane",
        50034 => "Header",
        50035 => "HeaderItem",
        50036 => "Table",
        50037 => "TitleBar",
        50038 => "Separator",
        _ => $"Control({id})"
    };

    private sealed class ThreadComCache
    {
        public IntPtr UiaPtr;
        public IntPtr CacheReq;
        public IntPtr TrueCond;
        public ElementFromHandleFn? ElementFromHandle;
    }

    [ThreadStatic]
    private static ThreadComCache? t_comCache;

    private static (ThreadComCache? cache, string? error) GetOrInitThreadComCache()
    {
        if (t_comCache != null)
            return (t_comCache, null);

        Guid clsid = CLSID_CUIAutomation8;
        Guid iid = IID_IUIAutomation;
        int hr = CoCreateInstance(ref clsid, IntPtr.Zero, CLSCTX_INPROC_SERVER, ref iid, out IntPtr uiaPtr);
        if (hr != 0 || uiaPtr == IntPtr.Zero)
            return (null, $"CoCreateInstance CUIAutomation8 hr=0x{hr:X8}");

        IntPtr cacheReq = IntPtr.Zero;
        IntPtr trueCond = IntPtr.Zero;
        try
        {
            var createCache = GetSlot<CreateCacheRequestFn>(uiaPtr, 20);
            hr = createCache(uiaPtr, out cacheReq);
            if (hr != 0 || cacheReq == IntPtr.Zero)
                return (null, $"CreateCacheRequest hr=0x{hr:X8}");

            var addProp = GetSlot<AddPropertyFn>(cacheReq, 3);
            addProp(cacheReq, UIA_NamePropertyId);
            addProp(cacheReq, UIA_ControlTypePropertyId);
            addProp(cacheReq, UIA_AutomationIdPropertyId);
            addProp(cacheReq, UIA_BoundingRectanglePropertyId);
            addProp(cacheReq, UIA_IsOffscreenPropertyId);
            addProp(cacheReq, UIA_IsEnabledPropertyId);
            addProp(cacheReq, UIA_ClassNamePropertyId);

            var putScope = GetSlot<PutTreeScopeFn>(cacheReq, 7);
            putScope(cacheReq, TreeScope_Element);

            var putMode = GetSlot<PutAutomationElementModeFn>(cacheReq, 11);
            putMode(cacheReq, AutomationElementMode_None);

            var createTrue = GetSlot<CreateTrueConditionFn>(uiaPtr, 21);
            hr = createTrue(uiaPtr, out trueCond);
            if (hr != 0 || trueCond == IntPtr.Zero)
                return (null, $"CreateTrueCondition hr=0x{hr:X8}");

            t_comCache = new ThreadComCache
            {
                UiaPtr = uiaPtr,
                CacheReq = cacheReq,
                TrueCond = trueCond,
                ElementFromHandle = GetSlot<ElementFromHandleFn>(uiaPtr, 6)
            };
            return (t_comCache, null);
        }
        catch (Exception ex)
        {
            if (trueCond != IntPtr.Zero) Marshal.Release(trueCond);
            if (cacheReq != IntPtr.Zero) Marshal.Release(cacheReq);
            Marshal.Release(uiaPtr);
            return (null, $"Uia3Com init failed: {ex.Message}");
        }
    }

    public static (int rawCount, int keptCount, string? error) ScanHwndCached(IntPtr hwnd)
    {
        var (cache, initErr) = GetOrInitThreadComCache();
        if (cache == null || cache.ElementFromHandle == null)
            return (0, 0, initErr ?? "Uia3Com initialization failed");

        IntPtr rootEl = IntPtr.Zero;
        IntPtr arrPtr = IntPtr.Zero;

        try
        {
            int hr = cache.ElementFromHandle(cache.UiaPtr, hwnd, out rootEl);
            if (hr != 0 || rootEl == IntPtr.Zero)
                return (0, 0, $"ElementFromHandle hr=0x{hr:X8}");

            var findAllBuildCache = GetSlot<FindAllBuildCacheFn>(rootEl, 8);
            hr = findAllBuildCache(rootEl, TreeScope_Descendants, cache.TrueCond, cache.CacheReq, out arrPtr);
            if (hr != 0 || arrPtr == IntPtr.Zero)
                return (0, 0, $"FindAllBuildCache hr=0x{hr:X8}");

            var getLength = GetSlot<GetLengthFn>(arrPtr, 3);
            getLength(arrPtr, out int count);
            var getEl = GetSlot<GetElementFn>(arrPtr, 4);

            IntPtr lastVtable = IntPtr.Zero;
            GetIntFn? getOff = null;
            GetRectFn? getRect = null;
            GetIntFn? getType = null;
            GetBstrFn? getName = null;
            GetBstrFn? getAutoId = null;

            int kept = 0;
            for (int i = 0; i < count; i++)
            {
                if (getEl(arrPtr, i, out IntPtr item) != 0 || item == IntPtr.Zero)
                    continue;
                try
                {
                    IntPtr vtable = Marshal.ReadIntPtr(item);
                    if (vtable != lastVtable)
                    {
                        lastVtable = vtable;
                        getOff = Marshal.GetDelegateForFunctionPointer<GetIntFn>(Marshal.ReadIntPtr(vtable, 70 * IntPtr.Size));
                        getRect = Marshal.GetDelegateForFunctionPointer<GetRectFn>(Marshal.ReadIntPtr(vtable, 75 * IntPtr.Size));
                        getType = Marshal.GetDelegateForFunctionPointer<GetIntFn>(Marshal.ReadIntPtr(vtable, 53 * IntPtr.Size));
                        getName = Marshal.GetDelegateForFunctionPointer<GetBstrFn>(Marshal.ReadIntPtr(vtable, 55 * IntPtr.Size));
                        getAutoId = Marshal.GetDelegateForFunctionPointer<GetBstrFn>(Marshal.ReadIntPtr(vtable, 61 * IntPtr.Size));
                    }

                    getOff!(item, out int isOffscreen);
                    if (isOffscreen != 0) continue;

                    getRect!(item, out RECT rc);
                    if (rc.Right <= rc.Left || rc.Bottom <= rc.Top) continue;

                    getType!(item, out int ctId);
                    string role = ControlTypeIdToName(ctId);

                    getName!(item, out IntPtr nameBstr);
                    string name = ConsumeBstr(nameBstr);

                    getAutoId!(item, out IntPtr idBstr);
                    string autoId = ConsumeBstr(idBstr);

                    if ((role == "Pane" || role == "Group" || role == "Custom" || role == "ScrollBar" || role == "Thumb" || role == "Separator")
                        && string.IsNullOrWhiteSpace(name)
                        && string.IsNullOrWhiteSpace(autoId))
                    {
                        continue;
                    }
                    kept++;
                }
                finally
                {
                    Marshal.Release(item);
                }
            }
            return (count, kept, null);
        }
        finally
        {
            if (arrPtr != IntPtr.Zero) Marshal.Release(arrPtr);
            if (rootEl != IntPtr.Zero) Marshal.Release(rootEl);
        }
    }
}
