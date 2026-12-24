namespace VTWatcherApp;

internal static class Program
{
    [STAThread]
    static void Main()
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);

        Application.ThreadException += (s, e) => HandleCrash(e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (s, e) =>
            HandleCrash(e.ExceptionObject as Exception ?? new Exception("Unknown fatal error"));
        AppDomain.CurrentDomain.ProcessExit += (s, e) => HideTrayIcon();

        Loc.SetMode(AppConfig.Load().Language);

        using var mutex = new Mutex(true, "VTWatcherApp_SingleInstance", out bool createdNew);
        if (!createdNew)
        {
            MessageBox.Show(Loc.T("VT Watcher is already running (check your system tray)."),
                "VT Watcher", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        Application.Run(new TrayAppContext());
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
        HideTrayIcon();
        MessageBox.Show(
            Loc.T("VT Watcher hit an unexpected error and recovered:\n\n{0}\n\nDetails were saved to the log file.", ex.Message),
            Loc.T("VT Watcher - Error"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }
}