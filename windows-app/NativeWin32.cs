using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace Custroll.Windows;

public static class NativeWin32
{
    public const int SM_CXSCREEN = 0;
    public const int SM_CYSCREEN = 1;
    public const int SM_XVIRTUALSCREEN = 76;
    public const int SM_YVIRTUALSCREEN = 77;
    public const int SM_CXVIRTUALSCREEN = 78;
    public const int SM_CYVIRTUALSCREEN = 79;

    private const uint INPUT_MOUSE = 0;
    private const uint INPUT_KEYBOARD = 1;

    private const uint MOUSEEVENTF_MOVE = 0x0001;
    private const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    private const uint MOUSEEVENTF_LEFTUP = 0x0004;
    private const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
    private const uint MOUSEEVENTF_RIGHTUP = 0x0010;
    private const uint MOUSEEVENTF_WHEEL = 0x0800;
    private const uint MOUSEEVENTF_VIRTUALDESK = 0x4000;
    private const uint MOUSEEVENTF_ABSOLUTE = 0x8000;

    private const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
    private const uint KEYEVENTF_KEYUP = 0x0002;
    private const uint KEYEVENTF_UNICODE = 0x0004;

    private const uint ES_SYSTEM_REQUIRED = 0x00000001;
    private const uint ES_DISPLAY_REQUIRED = 0x00000002;

    public const uint WM_GETOBJECT = 0x003D;
    public const int OBJID_CLIENT = -4;
    public const uint SMTO_ABORTIFHUNG = 0x0002;

    public const int WM_HOTKEY = 0x0312;
    public const uint MOD_ALT = 0x0001;
    public const uint MOD_CONTROL = 0x0002;
    public const uint MOD_SHIFT = 0x0004;
    public const uint MOD_WIN = 0x0008;
    public const uint MOD_NOREPEAT = 0x4000;

    private static readonly IntPtr HWND_TOPMOST = new(-1);
    private const uint SWP_NOSIZE = 0x0001;
    private const uint SWP_NOMOVE = 0x0002;
    private const uint SWP_SHOWWINDOW = 0x0040;
    private const int SW_SHOW = 5;
    private const int SW_RESTORE = 9;

    private const uint FLASHW_STOP = 0;
    private const uint FLASHW_ALL = 3;
    private const uint FLASHW_TIMERNOFG = 12;

    [StructLayout(LayoutKind.Sequential)]
    private struct FLASHWINFO
    {
        public uint cbSize;
        public IntPtr hwnd;
        public uint dwFlags;
        public uint uCount;
        public uint dwTimeout;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left, Top, Right, Bottom;
        public int Width => Right - Left;
        public int Height => Bottom - Top;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT
    {
        public uint type;
        public INPUTUNION u;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct INPUTUNION
    {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MOUSEINPUT
    {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KEYBDINPUT
    {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SYSTEM_POWER_STATUS
    {
        public byte ACLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag;
        public int BatteryLifeTime;
        public int BatteryFullLifeTime;
    }

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")] public static extern int GetSystemMetrics(int nIndex);
    [DllImport("user32.dll")] public static extern uint GetDpiForSystem();
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, UIntPtr wParam, IntPtr lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
    [DllImport("user32.dll")] private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] private static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
    [DllImport("user32.dll")] private static extern bool FlashWindowEx(ref FLASHWINFO pwfi);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();
    [DllImport("user32.dll")] private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);
    [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr hDesktop);
    [DllImport("user32.dll")] public static extern bool FlashWindow(IntPtr hWnd, bool bInvert);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool UnregisterHotKey(IntPtr hWnd, int id);
    [DllImport("kernel32.dll")] public static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS sps);
    [DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);
    [DllImport("winmm.dll")] private static extern int waveOutGetVolume(IntPtr hwo, out uint dwVolume);

    public static (int Width, int Height) GetPrimaryScreenSize()
    {
        int w = GetSystemMetrics(SM_CXSCREEN);
        int h = GetSystemMetrics(SM_CYSCREEN);
        return (w > 0 ? w : 1920, h > 0 ? h : 1080);
    }

    public static int GetSystemDpi()
    {
        try { return (int)GetDpiForSystem(); } catch { return 96; }
    }

    public static bool IsWorkstationLocked()
    {
        var desk = OpenInputDesktop(0, false, 0x0100 /* DESKTOP_SWITCHDESKTOP */);
        if (desk == IntPtr.Zero) return true;
        CloseDesktop(desk);
        return false;
    }

    public static string GetProcessName(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero) return "";
        try
        {
            GetWindowThreadProcessId(hWnd, out uint pid);
            if (pid == 0) return "";
            using var proc = Process.GetProcessById((int)pid);
            return proc.ProcessName ?? "";
        }
        catch { return ""; }
    }

    public static void WakeDisplay()
    {
        try
        {
            SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
            // Tiny relative mouse nudge wakes an idle display
            var inputs = new[]
            {
                new INPUT
                {
                    type = INPUT_MOUSE,
                    u = new INPUTUNION { mi = new MOUSEINPUT { dx = 0, dy = 0, dwFlags = MOUSEEVENTF_MOVE } }
                }
            };
            SendInput(1, inputs, Marshal.SizeOf<INPUT>());
        }
        catch { }
    }

    /// <summary>
    /// Brings a standalone popup (such as an incoming agent call) cleanly to the foreground
    /// even when the main app window is hidden in the system tray (WhatsApp-style call popup).
    /// </summary>
    public static void ForceForegroundTopMost(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero) return;
        try
        {
            ShowWindow(hWnd, IsIconic(hWnd) ? SW_RESTORE : SW_SHOW);
            SetWindowPos(hWnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);

            IntPtr fg = GetForegroundWindow();
            uint curThread = GetCurrentThreadId();
            uint fgThread = fg != IntPtr.Zero ? GetWindowThreadProcessId(fg, out _) : 0;
            bool attached = false;
            try
            {
                if (fgThread != 0 && fgThread != curThread)
                    attached = AttachThreadInput(curThread, fgThread, true);
                BringWindowToTop(hWnd);
                SetForegroundWindow(hWnd);
            }
            finally
            {
                if (attached) AttachThreadInput(curThread, fgThread, false);
            }
        }
        catch { }
    }

    public static void StartFlashing(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero) return;
        try
        {
            var fi = new FLASHWINFO
            {
                cbSize = (uint)Marshal.SizeOf<FLASHWINFO>(),
                hwnd = hWnd,
                dwFlags = FLASHW_ALL | FLASHW_TIMERNOFG,
                uCount = 0,
                dwTimeout = 0
            };
            FlashWindowEx(ref fi);
        }
        catch { }
    }

    public static void StopFlashing(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero) return;
        try
        {
            var fi = new FLASHWINFO
            {
                cbSize = (uint)Marshal.SizeOf<FLASHWINFO>(),
                hwnd = hWnd,
                dwFlags = FLASHW_STOP,
                uCount = 0,
                dwTimeout = 0
            };
            FlashWindowEx(ref fi);
        }
        catch { }
    }

    public static int GetMasterVolumePercent()
    {
        try
        {
            if (waveOutGetVolume(IntPtr.Zero, out uint vol) == 0)
            {
                int left = (int)(vol & 0xFFFF);
                return Math.Clamp((left * 100) / 65535, 0, 100);
            }
        }
        catch { }
        return -1;
    }

    public static string GetProcessNameForWindow(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero) return "unknown";
        try
        {
            GetWindowThreadProcessId(hWnd, out uint pid);
            if (pid == 0) return "unknown";
            using var p = Process.GetProcessById((int)pid);
            return p.ProcessName;
        }
        catch
        {
            return "unknown";
        }
    }

    public static string GetWindowTitle(IntPtr hWnd)
    {
        var sb = new StringBuilder(256);
        GetWindowText(hWnd, sb, sb.Capacity);
        return sb.ToString();
    }

    public static string GetWindowClassName(IntPtr hWnd)
    {
        var sb = new StringBuilder(128);
        GetClassName(hWnd, sb, sb.Capacity);
        return sb.ToString();
    }

    private static (int AbsX, int AbsY) ToAbsoluteMouse(int x, int y)
    {
        int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        int vw = Math.Max(1, GetSystemMetrics(SM_CXVIRTUALSCREEN));
        int vh = Math.Max(1, GetSystemMetrics(SM_CYVIRTUALSCREEN));
        int ax = (int)Math.Round(((x - vx) * 65535.0) / Math.Max(1, vw - 1));
        int ay = (int)Math.Round(((y - vy) * 65535.0) / Math.Max(1, vh - 1));
        return (Math.Clamp(ax, 0, 65535), Math.Clamp(ay, 0, 65535));
    }

    public static bool MoveMouse(int x, int y)
    {
        var (ax, ay) = ToAbsoluteMouse(x, y);
        var inputs = new[]
        {
            new INPUT
            {
                type = INPUT_MOUSE,
                u = new INPUTUNION
                {
                    mi = new MOUSEINPUT
                    {
                        dx = ax,
                        dy = ay,
                        dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK
                    }
                }
            }
        };
        return SendInput(1, inputs, Marshal.SizeOf<INPUT>()) > 0;
    }

    public static bool MouseDown(int x, int y, bool rightButton = false)
    {
        var (ax, ay) = ToAbsoluteMouse(x, y);
        var flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK |
                    (rightButton ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_LEFTDOWN);
        var inputs = new[]
        {
            new INPUT { type = INPUT_MOUSE, u = new INPUTUNION { mi = new MOUSEINPUT { dx = ax, dy = ay, dwFlags = flags } } }
        };
        return SendInput(1, inputs, Marshal.SizeOf<INPUT>()) > 0;
    }

    public static bool MouseUp(int x, int y, bool rightButton = false)
    {
        var (ax, ay) = ToAbsoluteMouse(x, y);
        var flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK |
                    (rightButton ? MOUSEEVENTF_RIGHTUP : MOUSEEVENTF_LEFTUP);
        var inputs = new[]
        {
            new INPUT { type = INPUT_MOUSE, u = new INPUTUNION { mi = new MOUSEINPUT { dx = ax, dy = ay, dwFlags = flags } } }
        };
        return SendInput(1, inputs, Marshal.SizeOf<INPUT>()) > 0;
    }

    public static bool ClickAt(int x, int y, bool longClick = false)
    {
        // Move cursor first (exact pixel via SetCursorPos + SendInput) so hover/hit-testing settles
        // cleanly before LEFTDOWN (fixes missed clicks in Electron, Chromium, games, and canvas UIs).
        SetCursorPos(x, y);
        MoveMouse(x, y);
        Thread.Sleep(20);
        SetCursorPos(x, y);
        if (!MouseDown(x, y, rightButton: false)) return false;
        Thread.Sleep(longClick ? 650 : 55);
        return MouseUp(x, y, rightButton: false);
    }

    public static bool DragPath(int sx, int sy, int ex, int ey, int durationMs, int holdStartMs = 0, int holdEndMs = 0)
    {
        if (!MouseDown(sx, sy)) return false;
        if (holdStartMs > 0) Thread.Sleep(holdStartMs);
        int steps = Math.Clamp(durationMs / 16, 4, 120);
        int stepDelay = Math.Max(5, durationMs / steps);
        for (int i = 1; i <= steps; i++)
        {
            double t = (double)i / steps;
            int cx = (int)Math.Round(sx + (ex - sx) * t);
            int cy = (int)Math.Round(sy + (ey - sy) * t);
            MoveMouse(cx, cy);
            Thread.Sleep(stepDelay);
        }
        if (holdEndMs > 0) Thread.Sleep(holdEndMs);
        return MouseUp(ex, ey);
    }

    public static bool ScrollWheel(int delta, int? x = null, int? y = null)
    {
        if (x.HasValue && y.HasValue) MoveMouse(x.Value, y.Value);
        var inputs = new[]
        {
            new INPUT
            {
                type = INPUT_MOUSE,
                u = new INPUTUNION
                {
                    mi = new MOUSEINPUT
                    {
                        mouseData = unchecked((uint)delta),
                        dwFlags = MOUSEEVENTF_WHEEL
                    }
                }
            }
        };
        return SendInput(1, inputs, Marshal.SizeOf<INPUT>()) > 0;
    }

    private static readonly Dictionary<string, ushort> KeyMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ENTER"] = 0x0D, ["RETURN"] = 0x0D,
        ["BACK"] = 0x08, ["BACKSPACE"] = 0x08,
        ["TAB"] = 0x09,
        ["ESC"] = 0x1B, ["ESCAPE"] = 0x1B,
        ["SPACE"] = 0x20,
        ["PAGE_UP"] = 0x21, ["PGUP"] = 0x21,
        ["PAGE_DOWN"] = 0x22, ["PGDN"] = 0x22,
        ["END"] = 0x23,
        ["HOME"] = 0x24,
        ["LEFT"] = 0x25, ["UP"] = 0x26, ["RIGHT"] = 0x27, ["DOWN"] = 0x28,
        ["INSERT"] = 0x2D, ["DELETE"] = 0x2E, ["DEL"] = 0x2E,
        ["CTRL"] = 0x11, ["CONTROL"] = 0x11,
        ["ALT"] = 0x12, ["MENU"] = 0x12,
        ["SHIFT"] = 0x10,
        ["WIN"] = 0x5B, ["META"] = 0x5B, ["SUPER"] = 0x5B, ["CMD"] = 0x5B,
        ["BROWSER_BACK"] = 0xA6, ["BROWSER_FORWARD"] = 0xA7,
        ["VOLUME_MUTE"] = 0xAD, ["VOLUME_DOWN"] = 0xAE, ["VOLUME_UP"] = 0xAF,
        ["MEDIA_NEXT"] = 0xB0, ["MEDIA_PREV"] = 0xB1, ["MEDIA_STOP"] = 0xB2, ["MEDIA_PLAY_PAUSE"] = 0xB3,
        ["F1"] = 0x70, ["F2"] = 0x71, ["F3"] = 0x72, ["F4"] = 0x73,
        ["F5"] = 0x74, ["F6"] = 0x75, ["F7"] = 0x76, ["F8"] = 0x77,
        ["F9"] = 0x78, ["F10"] = 0x79, ["F11"] = 0x7A, ["F12"] = 0x7B,
    };

    public static ushort? ResolveVirtualKey(string keyName)
    {
        var k = (keyName ?? "").Trim().ToUpperInvariant();
        if (k.Length == 0) return null;
        if (KeyMap.TryGetValue(k, out var vk)) return vk;
        if (k.Length == 1)
        {
            char c = k[0];
            if (c is >= 'A' and <= 'Z' or >= '0' and <= '9')
                return (ushort)c;
        }
        return null;
    }

    public static bool SendKeyCombo(IReadOnlyList<ushort> vks)
    {
        if (vks.Count == 0) return false;
        var inputs = new List<INPUT>(vks.Count * 2);
        foreach (var vk in vks)
        {
            inputs.Add(new INPUT
            {
                type = INPUT_KEYBOARD,
                u = new INPUTUNION { ki = new KEYBDINPUT { wVk = vk, dwFlags = IsExtended(vk) ? KEYEVENTF_EXTENDEDKEY : 0u } }
            });
        }
        for (int i = vks.Count - 1; i >= 0; i--)
        {
            var vk = vks[i];
            inputs.Add(new INPUT
            {
                type = INPUT_KEYBOARD,
                u = new INPUTUNION { ki = new KEYBDINPUT { wVk = vk, dwFlags = KEYEVENTF_KEYUP | (IsExtended(vk) ? KEYEVENTF_EXTENDEDKEY : 0u) } }
            });
        }
        return SendInput((uint)inputs.Count, inputs.ToArray(), Marshal.SizeOf<INPUT>()) > 0;
    }

    private static bool IsExtended(ushort vk) =>
        vk is 0x21 or 0x22 or 0x23 or 0x24 or 0x25 or 0x26 or 0x27 or 0x28 or 0x2D or 0x2E or 0x5B or 0x5C;

    public static bool TypeUnicodeText(string text)
    {
        if (string.IsNullOrEmpty(text)) return true;
        var inputs = new List<INPUT>(text.Length * 2);
        foreach (char ch in text)
        {
            if (ch == '\r') continue;
            if (ch == '\n')
            {
                inputs.Add(new INPUT { type = INPUT_KEYBOARD, u = new INPUTUNION { ki = new KEYBDINPUT { wVk = 0x0D } } });
                inputs.Add(new INPUT { type = INPUT_KEYBOARD, u = new INPUTUNION { ki = new KEYBDINPUT { wVk = 0x0D, dwFlags = KEYEVENTF_KEYUP } } });
                continue;
            }
            inputs.Add(new INPUT { type = INPUT_KEYBOARD, u = new INPUTUNION { ki = new KEYBDINPUT { wScan = ch, dwFlags = KEYEVENTF_UNICODE } } });
            inputs.Add(new INPUT { type = INPUT_KEYBOARD, u = new INPUTUNION { ki = new KEYBDINPUT { wScan = ch, dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP } } });
        }
        if (inputs.Count == 0) return true;
        return SendInput((uint)inputs.Count, inputs.ToArray(), Marshal.SizeOf<INPUT>()) > 0;
    }

    public static T RunOnSta<T>(Func<T> func)
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA)
            return func();
        T result = default!;
        Exception? err = null;
        var t = new Thread(() =>
        {
            try { result = func(); }
            catch (Exception ex) { err = ex; }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.IsBackground = true;
        t.Start();
        t.Join(4000);
        if (err != null) throw err;
        return result;
    }
}
