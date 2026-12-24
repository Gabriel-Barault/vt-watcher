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
    private readonly Control _ui = new();   // marshals watcher events onto the UI thread

    // Exposed so Program.cs can force-hide the icon from any exit path
    // (normal exit, a caught crash, or AppDomain.ProcessExit), reducing the
    // chance of a stale/ghost tray icon surviving an abnormal shutdown.
    public static NotifyIcon? ActiveTrayIcon { get; private set; }

    public TrayAppContext()
    {
        _appIcon = LoadEmbeddedIcon();
        _config = AppConfig.Load();
        Theme.SetMode(_config.ThemeMode);

        RegisterStartup();

        var menu = new ContextMenuStrip();
        menu.Items.Add("Settings...", null, (s, e) => OpenSettings());
        menu.Items.Add("Scan History...", null, (s, e) => OpenHistory());
        menu.Items.Add("Open Log", null, (s, e) => OpenLog());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit", null, (s, e) => ExitApp());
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
        _trayIcon.DoubleClick += (s, e) => OpenSettings();

        _watcher = new FileWatcherService(_config);
        // The watcher raises these on thread-pool threads, which have no message loop: ShowBalloon's
        // cleanup Timer would never tick there and every toast would leave a stray tray icon.
        _ = _ui.Handle;   // create the handle on this (UI) thread
        _watcher.ScanCompleted += (f, r) => OnUi(() => OnScanCompleted(f, r));
        _watcher.ScanSkippedNoKey += f => OnUi(() => OnScanSkippedNoKey(f));
        _watcher.ScanTooLarge += f => OnUi(() => OnScanTooLarge(f));
        _watcher.ScanPending += f => OnUi(() => OnScanPending(f));
        _watcher.Start();

        if (!_config.HasApiKey())
        {
            OpenSettings();
        }
    }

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
            ShowBalloon("VT Watcher", "Settings saved. Watching is active.", _appIcon);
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
                ShowBalloon($"DANGER: {fileName}", $"{reason}. DO NOT RUN IT.", _appIcon, ToolTipIcon.Warning);
                break;
            case VerdictTier.Suspicious:
                ShowBalloon($"Review recommended: {fileName}", $"{reason}. Worth a manual look before running.", _appIcon, ToolTipIcon.Warning);
                break;
            case VerdictTier.LowConfidence:
                ShowBalloon($"Low-confidence flag: {fileName}", $"{reason}. Likely a false positive, but you can review the report.", _appIcon, ToolTipIcon.Info);
                break;
            default:
                ShowBalloon($"Clean: {fileName}", $"{reason}.", _appIcon, ToolTipIcon.Info);
                break;
        }
    }

    private void OnScanSkippedNoKey(string fileName)
    {
        HistoryStore.Add(new HistoryEntry { Timestamp = DateTime.Now, FileName = fileName, Status = "NoKey" });
        ShowBalloon("VT Watcher not configured",
            "Add your VirusTotal API key in Settings to scan downloaded files.",
            _appIcon, ToolTipIcon.Warning);
    }

    private void OnScanTooLarge(string fileName)
    {
        HistoryStore.Add(new HistoryEntry { Timestamp = DateTime.Now, FileName = fileName, Status = "TooLarge" });
        ShowBalloon($"Can't auto-scan {fileName}",
            "File exceeds the 32MB free API limit. Scan it manually at virustotal.com.",
            _appIcon, ToolTipIcon.Warning);
    }

    private void OnScanPending(string fileName)
    {
        HistoryStore.Add(new HistoryEntry { Timestamp = DateTime.Now, FileName = fileName, Status = "Pending" });
        ShowBalloon($"{fileName} scan pending",
            "VirusTotal is still analyzing it. Check back on the site.",
            _appIcon, ToolTipIcon.Info);
    }

    public static void ShowBalloon(string title, string text, Icon icon, ToolTipIcon tipIcon = ToolTipIcon.Info)
    {
        var tip = new NotifyIcon { Icon = icon };
        tip.BalloonTipTitle = title;
        tip.BalloonTipText = text;
        tip.BalloonTipIcon = tipIcon;
        tip.Visible = true;
        tip.ShowBalloonTip(8000);

        var hideTimer = new System.Windows.Forms.Timer { Interval = 9000 };
        hideTimer.Tick += (s, e) =>
        {
            try
            {
                tip.Visible = false;
                tip.Dispose();
            }
            catch { /* already disposed, ignore */ }
            finally
            {
                hideTimer.Stop();
                hideTimer.Dispose();
            }
        };
        hideTimer.Start();
    }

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
            key?.SetValue("VTWatcherApp", $"\"{exePath}\"");
        }
        catch { /* ignore - non fatal */ }
    }
}
