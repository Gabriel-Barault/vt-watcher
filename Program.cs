namespace VTWatcherApp;

internal static class Program
{
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(int processId);

    /// <summary>
    /// --open vtwatcher:history: a clicked notification. --forget: clear our notifications (uninstall).
    /// --scan "file": scan it, in the running copy if there is one (right-click menu).
    /// --startup: launched by Windows at login, stay in the tray. --quit: ask the running copy to exit (used by
    /// the installer). No argument: the user opened it, so show Settings, in the running copy if there is one.
    /// </summary>
    [STAThread]
    static void Main(string[] args)
    {
        Loc.FixFormats();
        if (args is [YaraEngine.Argument]) { YaraEngine.Serve(); return; }   // helper process, see YaraEngine
        bool startup = args.Contains("--startup"), quit = args.Contains("--quit");
        int at = Array.IndexOf(args, "--scan");
        string? scan = at >= 0 && at + 1 < args.Length ? args[at + 1] : null;
        at = Array.IndexOf(args, "--open");
        string? open = at >= 0 && at + 1 < args.Length && args[at + 1].StartsWith(Toasts.Scheme, StringComparison.OrdinalIgnoreCase) ? args[at + 1] : null;
        if (args.Contains("--forget")) { Toasts.Clear(); return; }
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);

        Application.ThreadException += (s, e) => HandleCrash(e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (s, e) =>
        {
            HideTrayIcon();   // only here: after a ThreadException the app keeps running and needs its icon
            HandleCrash(e.ExceptionObject as Exception ?? new Exception("Unknown fatal error"));
        };
        AppDomain.CurrentDomain.ProcessExit += (s, e) => HideTrayIcon();

        Loc.SetMode(AppConfig.Load().Language);

        using var showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, "VTWatcherApp_Show");
        using var quitSignal = new EventWaitHandle(false, EventResetMode.AutoReset, "VTWatcherApp_Quit");
        using var mutex = new Mutex(true, "VTWatcherApp_SingleInstance", out bool createdNew);
        if (!createdNew)
        {
            if (quit) quitSignal.Set();
            else if (scan != null) ScanPipe.Send(scan);
            else if (open != null) { AllowSetForegroundWindow(-1); ScanPipe.Send(open); }
            else if (!startup)
            {
                AllowSetForegroundWindow(-1);   // let the running copy bring its window to the front
                showSignal.Set();
            }
            return;
        }
        if (quit) return;

        var context = new TrayAppContext(showWindow: !startup && scan == null && open == null, updated: args.Contains("--updated"));
        ScanPipe.Listen(context.Request);
        if ((scan ?? open) is { } request) context.Request(request);
        ThreadPool.RegisterWaitForSingleObject(showSignal, (_, _) => context.RequestSettings(), null, -1, false);
        ThreadPool.RegisterWaitForSingleObject(quitSignal, (_, _) => context.RequestExit(), null, -1, true);
        Application.Run(context);
    }

    private static void HideTrayIcon()
    {
        try
        {
            if (TrayAppContext.ActiveTrayIcon != null)
                TrayAppContext.ActiveTrayIcon.Visible = false;
        }
        catch { /* best effort - process is already shutting down */ }
    }

    private static void HandleCrash(Exception ex)
    {
        Logger.Log($"UNHANDLED EXCEPTION: {ex}");
        MessageBox.Show(
            Loc.T("VT Watcher hit an unexpected error and recovered:\n\n{0}\n\nDetails were saved to the log file.", ex.Message),
            Loc.T("VT Watcher - Error"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }
}