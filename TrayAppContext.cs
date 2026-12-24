using System.Reflection;
using Microsoft.Win32;

namespace VTWatcherApp;

public class TrayAppContext : ApplicationContext
{
    private readonly NotifyIcon _trayIcon;
    private readonly Icon _appIcon;
    private AppConfig _config;
    private readonly FileWatcherService _watcher;
    private SettingsForm? _settingsForm;
    private HistoryForm? _historyForm;
    private static ToastQueue? _toasts;
    private readonly Control _ui = new();   // marshals watcher events onto the UI thread

    // Exposed so Program.cs can force-hide the icon from any exit path
    // (normal exit, a caught crash, or AppDomain.ProcessExit), reducing the
    // chance of a stale/ghost tray icon surviving an abnormal shutdown.
    public static NotifyIcon? ActiveTrayIcon { get; private set; }

    public TrayAppContext(bool showWindow = false)
    {
        _appIcon = LoadEmbeddedIcon();
        _config = AppConfig.Load();
        Theme.SetMode(_config.ThemeMode);
        Loc.SetMode(_config.Language);

        RegisterStartup();

        var menu = new ContextMenuStrip();
        var miSettings = menu.Items.Add("", null, (s, e) => OpenSettings());
        var miHistory = menu.Items.Add("", null, (s, e) => OpenHistory());
        var miLog = menu.Items.Add("", null, (s, e) => OpenLog());
        menu.Items.Add(new ToolStripSeparator());
        var miExit = menu.Items.Add("", null, (s, e) => ExitApp());
        void MenuText()
        {
            miSettings.Text = Loc.T("Settings...");
            miHistory.Text = Loc.T("Scan History...");
            miLog.Text = Loc.T("Open Log");
            miExit.Text = Loc.T("Exit");
        }
        MenuText();
        Loc.Changed += MenuText;
        menu.ShowImageMargin = false;
        ThemedMenuRenderer.Apply(menu);
        Theme.Changed += () => ThemedMenuRenderer.Apply(menu);

        _trayIcon = new NotifyIcon
        {
            Icon = _appIcon,
            Text = "VT Watcher",
            Visible = true,
            ContextMenuStrip = menu
        };
        ActiveTrayIcon = _trayIcon;
        _toasts = new ToastQueue(_trayIcon);
        _trayIcon.DoubleClick += (s, e) => OpenSettings();

        _watcher = new FileWatcherService(_config);
        // The watcher raises these on thread-pool threads, but the tray icon and its toasts
        // belong to the UI thread.
        _ = _ui.Handle;   // create the handle on this (UI) thread
        _watcher.ScanCompleted += (f, r) => OnUi(() => OnScanCompleted(f, r));
        _watcher.ScanSkippedNoKey += f => OnUi(() => OnScanSkippedNoKey(f));
        _watcher.ScanTooLarge += f => OnUi(() => OnScanTooLarge(f));
        _watcher.ScanPending += f => OnUi(() => OnScanPending(f));
        _watcher.Start();

        if (showWindow || !_config.HasApiKey())
        {
            OpenSettings();
        }
    }

    // Called from other threads (see Program.Main).
    public void RequestSettings() => OnUi(OpenSettings);
    public void RequestExit() => OnUi(ExitApp);

    private void OnUi(Action action)
    {
        try { _ui.BeginInvoke(action); }
        catch (InvalidOperationException) { /* shutting down */ }
    }

    private void OpenSettings()
    {
        if (_settingsForm != null && !_settingsForm.IsDisposed)
        {
            _settingsForm.WindowState = FormWindowState.Normal;
            _settingsForm.Show();
            _settingsForm.Activate();
            return;
        }

        _settingsForm = new SettingsForm(_config, _appIcon);
        _settingsForm.SettingsSaved += () =>
        {
            _config = AppConfig.Load();
            _watcher.UpdateConfig(_config);
            ShowBalloon("VT Watcher", Loc.T("Settings saved. Watching is active."));
        };
        _settingsForm.Show();
    }

    private void OpenHistory()
    {
        if (_historyForm != null && !_historyForm.IsDisposed)
        {
            _historyForm.WindowState = FormWindowState.Normal;
            _historyForm.LoadEntries();
            _historyForm.Show();
            _historyForm.Activate();
            return;
        }

        _historyForm = new HistoryForm(_appIcon);
        _historyForm.Show();
    }

    private void OpenLog()
    {
        try
        {
            if (!File.Exists(AppConfig.LogPath))
                File.WriteAllText(AppConfig.LogPath, "");
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(AppConfig.LogPath) { UseShellExecute = true });
        }
        catch { /* ignore */ }
    }

    private void ExitApp()
    {
        _watcher.Dispose();
        _trayIcon.Visible = false;
        Application.Exit();
    }

    private void OnScanCompleted(string fileName, ScanResult result)
    {
        var link = $"https://www.virustotal.com/gui/file/{result.Hash}";
        var verdict = VerdictClassifier.Classify(result);

        HistoryStore.Add(new HistoryEntry
        {
            Timestamp = DateTime.Now,
            FileName = fileName,
            Status = verdict.Tier.ToString(),   // legacy field kept populated (Clean / Malicious / ...)
            Malicious = result.Malicious,
            Suspicious = result.Suspicious,
            Total = result.Total,
            Hash = result.Hash,
            Link = link,
            Tier = verdict.Tier.ToString(),
            ReasonSummary = verdict.ReasonSummary,
            Reputation = result.Reputation,
            VotesMalicious = result.VotesMalicious,
            VotesHarmless = result.VotesHarmless,
            Tags = new List<string>(result.Tags),
            YaraRuleNames = new List<string>(result.YaraRuleNames),
            EngineHits = result.Hits.Select(h => new HistoryEngineHit { EngineName = h.EngineName, Result = h.Result }).ToList()
        });

        var reason = verdict.ReasonSummary;
        switch (verdict.Tier)
        {
            case VerdictTier.Malicious:
                ShowBalloon(Loc.T("DANGER: {0}", fileName), Loc.T("DO NOT RUN IT. {0}.", reason), ToastKind.Malicious);
                break;
            case VerdictTier.Suspicious:
                ShowBalloon(Loc.T("Review recommended: {0}", fileName), Loc.T("{0}. Worth a manual look before running.", reason), ToastKind.Suspicious);
                break;
            case VerdictTier.LowConfidence:
                ShowBalloon(Loc.T("Low-confidence flag: {0}", fileName), Loc.T("{0}. Likely a false positive, but you can review the report.", reason), ToastKind.LowConfidence);
                break;
            default:
                ShowBalloon(Loc.T("Clean: {0}", fileName), $"{reason}.", ToastKind.Clean);
                break;
        }
    }

    private void OnScanSkippedNoKey(string fileName)
    {
        HistoryStore.Add(new HistoryEntry { Timestamp = DateTime.Now, FileName = fileName, Status = "NoKey" });
        ShowBalloon(Loc.T("VT Watcher not configured"),
            Loc.T("Add your VirusTotal API key in Settings to scan downloaded files."),
            ToastKind.NotScanned);
    }

    private void OnScanTooLarge(string fileName)
    {
        HistoryStore.Add(new HistoryEntry { Timestamp = DateTime.Now, FileName = fileName, Status = "TooLarge" });
        ShowBalloon(Loc.T("Can't auto-scan {0}", fileName),
            Loc.T("File exceeds the 32MB free API limit. Scan it manually at virustotal.com."),
            ToastKind.NotScanned);
    }

    private void OnScanPending(string fileName)
    {
        HistoryStore.Add(new HistoryEntry { Timestamp = DateTime.Now, FileName = fileName, Status = "Pending" });
        ShowBalloon(Loc.T("{0} scan pending", fileName),
            Loc.T("VirusTotal is still analyzing it. Check back on the site."),
            ToastKind.Info);
    }

    /// <summary>Toasts come from the one permanent tray icon (a NotifyIcon per toast showed up as extra icons).</summary>
    public static void ShowBalloon(string title, string text, ToastKind kind = ToastKind.Info) =>
        _toasts?.Show(title, text, kind);

    private static Icon LoadEmbeddedIcon()
    {
        var asm = Assembly.GetExecutingAssembly();
        var resourceName = asm.GetManifestResourceNames().First(n => n.EndsWith("vt_icon.png"));
        using var stream = asm.GetManifestResourceStream(resourceName)!;
        using var sourceBitmap = new Bitmap(stream);
        using var resized = new Bitmap(sourceBitmap, new Size(32, 32));

        // Standard .NET approach: convert a Bitmap to a runtime Icon via the Win32
        // HICON. This is what the vast majority of WinForms apps use to set
        // Form.Icon/NotifyIcon.Icon at runtime from an arbitrary image, and Windows
        // decodes it correctly everywhere (title bar, Alt-Tab, taskbar, tray) - unlike
        // a hand-built multi-resolution .ico with PNG-compressed small entries, which
        // Windows' small-icon (title bar) code path failed to decode, silently
        // falling back to a generic system icon there even though larger consumers
        // (like a PictureBox showing the same image directly) rendered it fine.
        // The returned Icon owns a copy of the handle (Icon.FromHandle does NOT),
        // so it must be disposed - acceptable here since it lives for the app's
        // entire lifetime as a single shared instance.
        var hIcon = resized.GetHicon();
        return Icon.FromHandle(hIcon);
    }

    private static void RegisterStartup()
    {
        try
        {
            var exePath = Application.ExecutablePath;
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true);
            key?.SetValue("VTWatcherApp", $"\"{exePath}\" --startup");
        }
        catch { /* ignore - non fatal */ }
    }
}
