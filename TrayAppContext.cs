using System.Reflection;
using Microsoft.Win32;

namespace VTWatcherApp;

public class TrayAppContext : ApplicationContext
{
    private readonly NotifyIcon _trayIcon;
    private readonly Icon _appIcon;
    private readonly Icon _alertIcon;
    private AppConfig _config;
    private readonly ScanService _scans;
    private QuarantineForm? _quarantineForm;
    private readonly List<(string File, VtFailure Failure)> _unchecked = new();
    private readonly System.Windows.Forms.Timer _uncheckedTimer = new() { Interval = 4000 };
    private readonly System.Windows.Forms.Timer _updateTimer = new() { Interval = 60_000 };
    private readonly System.Windows.Forms.Timer _rulesTimer = new() { Interval = 3000 };
    private readonly HashSet<string> _asking = new();
    private readonly ToolStripItem _miUpdate;
    private Update? _update;
    private bool _toldFolderMissing, _alert;
    private readonly System.Windows.Forms.Timer _seenTimer = new() { Interval = 3000 };
    private readonly List<string> _uploading = new(), _waitingFor = new();
    private readonly System.Windows.Forms.Timer _uploadingTimer = new() { Interval = 1500 };
    private SettingsForm? _settingsForm;
    private HistoryForm? _historyForm;
    private ResultForm? _resultForm;
    private static ToastQueue? _toasts;
    private static TrayAppContext? _instance;
    private readonly Control _ui = new();   // marshals watcher events onto the UI thread

    // Exposed so Program.cs can force-hide the icon from any exit path
    // (normal exit, a caught crash, or AppDomain.ProcessExit), reducing the
    // chance of a stale/ghost tray icon surviving an abnormal shutdown.
    public static NotifyIcon? ActiveTrayIcon { get; private set; }

    public TrayAppContext(bool showWindow = false, bool updated = false)
    {
        _appIcon = LoadEmbeddedIcon();
        _alertIcon = LoadEmbeddedIcon(alert: true);
        _config = AppConfig.Load();
        Theme.SetMode(_config.ThemeMode);
        Loc.SetMode(_config.Language);

        _instance = this;
        Toasts.Register();
        StartupEntry.Apply(_config.StartWithWindows);
        ExplorerMenu.Apply(_config.ExplorerMenu);

        var menu = new ContextMenuStrip();
        var miSettings = menu.Items.Add("", null, (s, e) => OpenSettings());
        var miHistory = menu.Items.Add("", null, (s, e) => OpenHistory());
        var miQuarantine = menu.Items.Add("", null, (s, e) => OpenQuarantine());
        var miLog = menu.Items.Add("", null, (s, e) => OpenLog());
        _miUpdate = menu.Items.Add("", null, async (s, e) => await CheckForUpdateAsync(asked: true));
        _miUpdate.Visible = UpdateChecker.Repo.Length > 0;
        menu.Items.Add(new ToolStripSeparator());
        var miExit = menu.Items.Add("", null, (s, e) => ExitApp());
        void MenuText()
        {
            miSettings.Text = Loc.T("Settings...");
            miHistory.Text = Loc.T("Scan History...");
            miQuarantine.Text = Loc.T("Quarantine...");
            _miUpdate!.Text = _update != null ? Loc.T("Update to version {0}...", _update.Version) : Loc.T("Check for updates...");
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
        _trayIcon.DoubleClick += (s, e) => { if (_alert) OpenHistory(); else OpenSettings(); };

        _scans = new ScanService(_config);
        // The scanner raises these on thread-pool threads, but the tray icon and its toasts
        // belong to the UI thread.
        _ = _ui.Handle;   // create the handle on this (UI) thread
        _scans.Finished += (e, manual) => OnUi(() => OnFinished(e, manual));
        _scans.NotChecked += (f, why) => OnUi(() => OnNotChecked(f, why));
        _scans.LocalMatch += e => OnUi(() => OnLocalMatch(e));
        _scans.StillPending += f => OnUi(() => ShowBalloon(Loc.T("{0} scan pending", f),
            Loc.T("VirusTotal needs more time. You'll be told when the result is in."), ToastKind.Info));
        _scans.ConsentNeeded += (id, f) => OnUi(() => OnConsentNeeded(id, f));
        _scans.StateChanged += () => OnUi(OnStateChanged);
        _scans.Uploading += f => OnUi(() => { _uploading.Add(f); _waitingFor.Add(f); _uploadingTimer.Stop(); _uploadingTimer.Start(); });
        _uploadingTimer.Tick += (s, e) => ShowUploading();
        HistoryStore.Changed += () => OnUi(UpdateAlert);
        UpdateAlert();
        _seenTimer.Tick += (s, e) => SyncSeen();
        _seenTimer.Start();
        _uncheckedTimer.Tick += (s, e) => ShowNotChecked();
        _scans.Start();
        OnStateChanged();
        Loc.Changed += () => { ExplorerMenu.Apply(_config.ExplorerMenu); OnStateChanged(); };

        // First check after a minute, so it never competes with login; then daily.
        _updateTimer.Tick += async (s, e) => { _updateTimer.Interval = 24 * 60 * 60 * 1000; UpdateChecker.CleanUp(); await CheckForUpdateAsync(asked: false); };
        _updateTimer.Start();

        // Hourly, but it only downloads when the rules are a week old or the last try failed.
        _rulesTimer.Tick += (s, e) => { _rulesTimer.Interval = 60 * 60 * 1000; UpdateRules(); };
        _rulesTimer.Start();

        if (updated) ShowBalloon("VT Watcher", Loc.T("Updated to version {0}.", UpdateChecker.CurrentText));
        if (showWindow || !_config.HasApiKey())
        {
            OpenSettings();
        }
    }

    // Called from other threads (see Program.Main).
    public void RequestSettings() => OnUi(OpenSettings);
    /// <summary>From another launch: a file to scan, or a vtwatcher: link from a notification.</summary>
    public void Request(string what)
    {
        if (what.StartsWith(Toasts.Scheme, StringComparison.OrdinalIgnoreCase)) OnUi(() => Open(what[Toasts.Scheme.Length..]));
        else RequestScan(what);
    }
    private void RequestScan(string path) => OnUi(() =>
    {
        if (!File.Exists(path)) return;
        ShowBalloon(Loc.T("Scanning {0}", Path.GetFileName(path)), Loc.T("You'll be told when the result is in."));
        _scans.ScanNow(path);
    });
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

        _settingsForm = new SettingsForm(_config, _appIcon, DescribeStatus);
        _settingsForm.SettingsSaved += () =>
        {
            _config = AppConfig.Load();
            _scans.UpdateConfig(_config);
            UpdateRules();
            ExplorerMenu.Apply(_config.ExplorerMenu);
            StartupEntry.Apply(_config.StartWithWindows);
            // A missing folder gets its own toast; don't claim to be watching.
            if (_scans.Status.State != WatchState.FolderMissing)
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
            SeenAll();
            return;
        }

        _historyForm = new HistoryForm(_appIcon, Recheck, OpenResult);
        _historyForm.Show();
        SeenAll();
    }

    private void Recheck(HistoryEntry e) => _scans.ScanNow(e.FullPath, e.Id.Length > 0 ? e.Id : null);

    /// <summary>The explanation of one result. One window at a time: a new one takes the place of the last.</summary>
    private void OpenResult(HistoryEntry entry)
    {
        if (_resultForm is { IsDisposed: false } open && (open.EntryId != entry.Id || entry.Id.Length == 0)) open.Close();
        if (_resultForm is not { IsDisposed: false }) _resultForm = new ResultForm(_appIcon, entry, Recheck, OpenQuarantine);
        _resultForm.Show();
        if (_resultForm.WindowState == FormWindowState.Minimized) _resultForm.WindowState = FormWindowState.Normal;
        _resultForm.Activate();
        if (entry.Id.Length == 0) return;
        Toasts.Remove(entry.Id);
        if (entry.Unseen) HistoryStore.MarkSeen(entry.Id);
    }

    private void OpenQuarantine()
    {
        if (_quarantineForm == null || _quarantineForm.IsDisposed) _quarantineForm = new QuarantineForm(_appIcon);
        _quarantineForm.Show();
        if (_quarantineForm.WindowState == FormWindowState.Minimized) _quarantineForm.WindowState = FormWindowState.Normal;
        _quarantineForm.Activate();
        SeenAll();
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
        _scans.Dispose();
        BalloonNative.Clear(_trayIcon);
        _trayIcon.Visible = false;
        Application.Exit();
    }

    private void UpdateRules() { if (_config.LocalRules) _ = Task.Run(() => YaraRules.UpdateAsync(asked: false)); }

    // ---------- scan events (UI thread) ----------

    /// <summary>The final result later replaces this notification: same tag.</summary>
    private void OnLocalMatch(HistoryEntry e)
    {
        _waitingFor.Remove(e.FileName);
        ShowBalloon(Loc.T("Don't open {0} for now", e.FileName), string.Join(" ", YaraNames.Explain(e.LocalRules).Take(1)) + " " + Loc.T("VirusTotal has not answered yet."),
            ToastKind.Suspicious, "result/" + e.Id, e.Id);
    }

    private void OnFinished(HistoryEntry e, bool manual)
    {
        _waitingFor.Remove(e.FileName);
        var target = "result/" + e.Id;
        var advice = Advice.For(e);
        void Toast(string title, string text, ToastKind kind)
        {
            if (ShowBalloon(title, text, kind, target, e.Id, e.Link) && e.Unseen) HistoryStore.Update(e.Id, x => x.Notified = true);
        }
        var name = e.InnerFile.Length > 0 ? $"{e.FileName} > {Path.GetFileName(e.InnerFile)}" : e.FileName;
        var reason = Advice.Brief(e);
        if (e.HasTier)
        {
            switch (e.ResolvedTier)
            {
                case VerdictTier.Malicious when e.QuarantineId.Length > 0:
                    Toast(Loc.T("DANGER: {0}", name), Loc.T("Moved to quarantine, so it can't run.") + " " + reason, ToastKind.Malicious);
                    break;
                case VerdictTier.Malicious when e.QuarantineFailed:
                    Toast(Loc.T("DANGER: {0}", name), Loc.T("DO NOT RUN IT. It could not be moved to quarantine.") + " " + reason, ToastKind.Malicious);
                    break;
                case VerdictTier.Malicious:
                    Toast(Loc.T("DANGER: {0}", name), Loc.T("DO NOT RUN IT.") + " " + reason, ToastKind.Malicious);
                    break;
                case VerdictTier.Suspicious:
                    Toast(Loc.T("Review recommended: {0}", name), $"{advice.Headline}. {reason}", ToastKind.Suspicious);
                    break;
                case VerdictTier.LowConfidence:
                    Toast(Loc.T("Low-confidence flag: {0}", name), $"{advice.Headline}. {reason}", advice.Kind);
                    break;
                case VerdictTier.Clean when advice.Kind == ToastKind.Suspicious:   // no detection, but it hides what it is
                    Toast(Loc.T("Be careful: {0}", name), advice.Action, ToastKind.Suspicious);
                    break;
                default:
                    Toast(Loc.T("Clean: {0}", e.FileName), reason, ToastKind.Clean);
                    break;
            }
            return;
        }
        switch (e.Status)
        {
            case "Incomplete":
                Toast(Loc.T("Only partly checked: {0}", e.FileName), e.Locked
                    ? Loc.T("This zip is password-protected, so its contents can't be checked. Malware is often sent this way.")
                    : Loc.T("Some of it could not be checked. Be careful before opening it."), ToastKind.NotScanned);
                break;
            case "TooLarge":
                Toast(Loc.T("NOT CHECKED: {0}", e.FileName), Loc.T("The file is over VirusTotal's 650 MB limit."), ToastKind.NotScanned);
                break;
            case "Failed":
                Toast(Loc.T("NOT CHECKED: {0}", e.FileName), Loc.T("VirusTotal gave no usable answer. Use Check again to retry."), ToastKind.NotScanned);
                break;
            case "NothingInside":
                Toast(e.FileName, Loc.T("The zip contains no programs or scripts to check."), ToastKind.Info);
                break;
            case "Missing" when manual:
                Toast(Loc.T("NOT CHECKED: {0}", e.FileName), Loc.T("The file was moved or deleted before it could be checked."), ToastKind.NotScanned);
                break;
        }
    }

    /// <summary>One toast per outage, not per file: ten downloads while offline should not take a minute to read.</summary>
    private void OnNotChecked(string fileName, VtFailure failure)
    {
        _unchecked.Add((fileName, failure));
        _uncheckedTimer.Stop();
        _uncheckedTimer.Start();
    }

    private void ShowNotChecked()
    {
        _uncheckedTimer.Stop();
        if (_unchecked.Count == 0) return;
        var (file, failure) = _unchecked[0];
        ShowBalloon(_unchecked.Count == 1 ? Loc.T("NOT CHECKED: {0}", file) : Loc.T("{0} files NOT CHECKED", _unchecked.Count),
            FailureText(failure), ToastKind.NotScanned, failure is VtFailure.NoKey or VtFailure.BadKey ? "settings" : "history", "notchecked",
            keep: failure is VtFailure.NoKey or VtFailure.BadKey);   // the others solve themselves
        _unchecked.Clear();
    }

    public static string FailureText(VtFailure failure) => failure switch
    {
        VtFailure.NoKey => Loc.T("Add your VirusTotal API key in Settings to scan downloaded files."),
        VtFailure.BadKey => Loc.T("VirusTotal rejected the API key. Check it in Settings."),
        VtFailure.Offline => Loc.T("VirusTotal can't be reached. It will be checked when the connection is back."),
        VtFailure.Quota => Loc.T("The VirusTotal request limit is used up. It will be checked later by itself."),
        VtFailure.FileBusy => Loc.T("Another program is using the file. It will be tried again."),
        _ => Loc.T("VirusTotal had a problem. It will be tried again.")
    };

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int w, int h, uint flags);

    private void OnConsentNeeded(string jobId, string fileName)
    {
        if (!_asking.Add(jobId)) return;
        var upload = new TaskDialogButton(Loc.T("Upload and scan"));
        var keep = new TaskDialogButton(Loc.T("Don't upload"));
        var page = new TaskDialogPage
        {
            Caption = "VT Watcher", Heading = Loc.T("VirusTotal doesn't know {0}", fileName),
            Text = Loc.T("To scan it, it has to be uploaded. Uploaded files can be seen by VirusTotal's partners and customers, so don't upload private documents."),
            Icon = TaskDialogIcon.Information, Buttons = { upload, keep }, DefaultButton = keep, AllowCancel = true
        };
        // The app has no window in front, so Windows would open this behind everything else.
        page.Created += (s, e) => SetWindowPos(page.BoundDialog!.Handle, -1, 0, 0, 0, 0, 0x0001 | 0x0002);   // topmost, keep size and place
        var answer = TaskDialog.ShowDialog(page);
        _asking.Remove(jobId);
        _scans.AnswerConsent(jobId, answer == upload);
    }

    private (VerdictTier, string) DescribeStatus()
    {
        var (state, waiting) = _scans.Status;
        return state switch
        {
            WatchState.NoKey => (VerdictTier.Malicious, Loc.T("Not configured - scanning paused")),
            WatchState.FolderMissing => (VerdictTier.Malicious, Loc.T("Folder to watch not found")),
            WatchState.BadKey => (VerdictTier.Malicious, Loc.T("API key rejected")),
            WatchState.Waiting => (VerdictTier.Suspicious, Loc.N(waiting, "{0} file waiting", "{0} files waiting", waiting)),
            _ => (VerdictTier.Clean, Loc.T("Active and scanning"))
        };
    }

    /// <summary>The toast is gone after seconds; the red icon stays until the result has been looked at, even after a restart.</summary>
    private void UpdateAlert()
    {
        bool unseen = HistoryStore.HasUnseen();
        if (unseen && _historyForm is { IsDisposed: false } && Form.ActiveForm == _historyForm) { SeenAll(); return; }
        _alert = unseen;
        _trayIcon.Icon = unseen ? _alertIcon : _appIcon;
        ShowTrayText();
    }

    /// <summary>
    /// Dismissing the notification counts as seen. Windows drops old ones by itself after about 3 days; that
    /// does not count, so the icon stays red in that case.
    /// </summary>
    private void SyncSeen()
    {
        if (!_alert || Toasts.Present() is not { } present) return;
        foreach (var e in HistoryStore.Load().Where(e => e.Unseen && e.Notified && !present.Contains(e.Id)))
            if (DateTime.Now - e.Timestamp is { TotalSeconds: > 15, TotalDays: < 2.5 }) HistoryStore.MarkSeen(e.Id);
    }

    /// <summary>Looking at the results also tidies up their notifications.</summary>
    private static void SeenAll()
    {
        foreach (var e in HistoryStore.Load().Where(e => e.Unseen)) Toasts.Remove(e.Id);
        HistoryStore.MarkSeen();
    }

    private void ShowTrayText() => _trayIcon.Text = "VT Watcher - "
        + (_alert ? Loc.T("DANGER found, open the scan history") : DescribeStatus().Item2);

    private void ShowUploading()
    {
        _uploadingTimer.Stop();
        _uploading.RemoveAll(f => !_waitingFor.Contains(f));   // answered in the meantime
        if (_uploading.Count == 0) return;
        ShowBalloon(_uploading.Count == 1 ? Loc.T("Still checking {0}", _uploading[0]) : Loc.T("Still checking {0} files", _uploading.Count),
            Loc.T("VirusTotal hasn't seen this before, so it takes a few minutes. Don't open it until you get the result."), ToastKind.Info);
        _uploading.Clear();
    }

    private void OnStateChanged()
    {
        ShowTrayText();
        if (_settingsForm is { IsDisposed: false }) _settingsForm.UpdateStatus();
        bool missing = _scans.Status.State == WatchState.FolderMissing;
        if (missing && !_toldFolderMissing)
            ShowBalloon(Loc.T("A folder is not being watched"), Loc.T("{0} can't be found. Check it in Settings.",
                    _config.WatchFolders.FirstOrDefault(f => !Directory.Exists(f)) ?? ""),
                ToastKind.NotScanned, "settings", "folder");
        if (!missing && _toldFolderMissing) Toasts.Remove("folder");
        if (_scans.Status.Waiting == 0) Toasts.Remove("notchecked");   // solved by itself
        _toldFolderMissing = missing;
    }

    /// <summary>Daily check: speaks up once per new version. From the menu: always answers.</summary>
    private async Task CheckForUpdateAsync(bool asked)
    {
        if (asked && _update != null) { UpdateDialog.Show(_update); return; }
        try
        {
            var update = await UpdateChecker.CheckAsync();
            if (update == null)
            {
                if (asked) UpdateDialog.Message(Loc.T("VT Watcher is up to date"), Loc.T("You have the latest version, {0}.", UpdateChecker.CurrentText), warning: false);
                return;
            }
            bool isNew = update.Version != _update?.Version;
            _update = update;
            _miUpdate.Text = Loc.T("Update to version {0}...", update.Version);
            if (asked) UpdateDialog.Show(update);
            else if (isNew) ShowBalloon(Loc.T("VT Watcher {0} is available", update.Version), Loc.T("Click to update."), ToastKind.Info, "update");
        }
        catch (Exception ex)
        {
            Logger.Log($"Update check failed: {ex.Message}");
            if (asked) UpdateDialog.Message(Loc.T("Could not check for updates"), Loc.T("GitHub can't be reached right now. Try again later."), warning: true);
        }
    }

    /// <summary>
    /// open: window shown on click. keep: leave it in the notification center; by default only
    /// for results that need attention. The rest are balloons that vanish, so the center never fills up.
    /// True if it was kept.
    /// </summary>
    public static bool ShowBalloon(string title, string text, ToastKind kind = ToastKind.Info, string open = "history",
        string? tag = null, string? link = null, bool? keep = null)
    {
        bool stays = keep ?? (kind is ToastKind.Malicious or ToastKind.Suspicious or ToastKind.NotScanned);
        if (stays && Toasts.Show(title, text, kind, open, tag, link)) return true;
        _toasts?.Show(title, text, kind, () => _instance?.Open(open));
        return false;
    }

    private void Open(string target)
    {
        target = target.Trim('/').ToLowerInvariant();
        if (target.StartsWith("result/") && HistoryStore.Load().FirstOrDefault(e => e.Id == target[7..] && e.Id.Length > 0) is { } entry)
        {
            OpenResult(entry);
            return;
        }
        switch (target)
        {
            case "settings": OpenSettings(); break;
            case "quarantine": OpenQuarantine(); break;
            case "update": _ = CheckForUpdateAsync(asked: true); break;
            default: OpenHistory(); break;
        }
    }

    private static Icon LoadEmbeddedIcon(bool alert = false)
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
        if (alert)
        {
            // Same red octagon with a cross as the DANGER toast, large enough to notice at tray size.
            using var g = Graphics.FromImage(resized);
            using var badge = ToastIcons.Draw(ToastKind.Malicious, 23);
            g.DrawImage(badge, 9, 9, 23, 23);
        }
        var hIcon = resized.GetHicon();
        return Icon.FromHandle(hIcon);
    }
}
