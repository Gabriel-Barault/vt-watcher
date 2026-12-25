using System.Reflection;
using System.Runtime.InteropServices;

namespace VTWatcherApp;

/// <summary>
/// NotifyIcon.ShowBalloonTip only offers the stock Windows icons. This sends the same balloon from the same
/// tray icon through Shell_NotifyIcon, which accepts a custom one. Returns false if anything is unavailable.
/// </summary>
internal static class BalloonNative
{
    private const uint NIM_MODIFY = 1, NIF_INFO = 0x10, NIIF_USER = 0x4, NIIF_LARGE_ICON = 0x20;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATA
    {
        public int cbSize;
        public IntPtr hWnd;
        public uint uID, uFlags, uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string szTip;
        public uint dwState, dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIconW(uint message, ref NOTIFYICONDATA data);

    /// <summary>Takes down a balloon on screen. Without this, quitting while one is visible leaves it stuck there.</summary>
    public static void Clear(NotifyIcon tray) => TryShow(tray, "", "", null);

    public static bool TryShow(NotifyIcon tray, string title, string text, Icon? icon)
    {
        try
        {
            // NotifyIcon keeps its window and id private; the runtime is bundled, so these names can't shift under us.
            const BindingFlags f = BindingFlags.NonPublic | BindingFlags.Instance;
            if (typeof(NotifyIcon).GetField("_window", f)?.GetValue(tray) is not NativeWindow window
                || typeof(NotifyIcon).GetField("_id", f)?.GetValue(tray) is not { } id || window.Handle == IntPtr.Zero)
                return false;

            var data = new NOTIFYICONDATA
            {
                cbSize = Marshal.SizeOf<NOTIFYICONDATA>(),
                hWnd = window.Handle,
                uID = Convert.ToUInt32(id),
                uFlags = NIF_INFO,
                szTip = "",
                szInfo = Fit(text, 255),
                szInfoTitle = Fit(title, 63),
                dwInfoFlags = icon == null ? 0 : NIIF_USER | NIIF_LARGE_ICON,
                hBalloonIcon = icon?.Handle ?? IntPtr.Zero
            };
            return Shell_NotifyIconW(NIM_MODIFY, ref data);
        }
        catch { return false; }
    }

    private static string Fit(string s, int max) => s.Length <= max ? s : s[..(max - 3)] + "...";
}
