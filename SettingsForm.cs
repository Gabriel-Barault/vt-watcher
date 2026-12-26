namespace VTWatcherApp;

public class SettingsForm : Form
{
    private readonly AppConfig _config;
    private readonly Icon _appIcon;
    public event Action? SettingsSaved;

    private FieldBox _apiKeyBox = null!;
    private const int MaxFolders = 5;
    private readonly List<(TableLayoutPanel Row, FieldBox Box, RoundedButton Remove)> _folderRows = new();
    private readonly List<string> _folders = new();
    private RoundedButton _addFolder = null!, _saveBtn = null!;
    private Action _fit = () => { };
    private bool _checkingKey;
    private ThemedCheckBox _subfoldersCheck = null!;
    private ThemedCheckBox _extExe = null!;
    private ThemedCheckBox _extScripts = null!, _extIso = null!, _extZip = null!;
    private ToggleSwitch _rules = null!, _quarantine = null!, _explorerMenu = null!, _startup = null!;
    private readonly Func<(VerdictTier Tier, string Text)> _status;
    private StatusBadge _statusBadge = null!;
    private Label _rulesState = null!;
    private RoundedButton _rulesUpdate = null!;
    private readonly Dictionary<ThemeMode, RoundedButton> _themeButtons = new();
    private readonly Dictionary<AppLanguage, RoundedButton> _languageButtons = new();

    public SettingsForm(AppConfig config, Icon appIcon, Func<(VerdictTier Tier, string Text)> status)
    {
        _status = status;
        _config = config;
        _appIcon = appIcon;
        BuildUi();
        LoadFromConfig();
        Theme.Bind(this);
    }

    private void BuildUi()
    {
        // Designer pattern: scaling must run AFTER all children exist, so suspend layout while building
        // and resume at the end (setting AutoScaleMode on a live form scales the still-empty form only).
        SuspendLayout();
        Loc.Bind(this, "VT Watcher - Settings");
        Icon = _appIcon;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = true;
        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterScreen;
        Font = Theme.FontBody;
        AutoSize = false;
        MinimumSize = new Size(620, 0);

        // Only Hide() here - never touch ShowInTaskbar in a Resize handler (recreates the handle ->
        // re-fires Resize -> infinite recursion / stack overflow).
        Resize += (s, e) =>
        {
            if (WindowState == FormWindowState.Minimized) Hide();
        };

        var outer = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 3
        };
        outer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        // Header and footer stay pinned; only the cards scroll, so Save is reachable on any screen height.
        outer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        outer.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        outer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(outer);

        var header = new BrandHeader(_appIcon, "VT Watcher", "Automatic VirusTotal scanning") { Margin = new Padding(0) };
        outer.Controls.Add(header, 0, 0);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            ColumnCount = 1,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(20, 16, 20, 0)
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        var scroll = new ScrollPanel { Dock = DockStyle.Fill, Margin = new Padding(0) };
        scroll.Controls.Add(root);
        outer.Controls.Add(scroll, 0, 1);

        // ---------- Card 1: API key ----------
        var keyCard = new Card { Margin = new Padding(0, 0, 0, 12) };
        keyCard.Controls.Add(Section("VirusTotal API key"));

        var step1 = new LinkLabel
        {
            AutoSize = true,
            Margin = new Padding(0, 8, 0, 4),
            Font = Theme.FontBody,
            LinkBehavior = LinkBehavior.HoverUnderline
        };
        step1.LinkClicked += (s, e) => OpenUrl("https://www.virustotal.com/gui/join-us");
        Loc.Bind(step1, "1.  Create a free VirusTotal account");
        keyCard.Controls.Add(step1);

        var step2 = Theme.MakeLabel("", TextRole.Muted);
        Loc.Bind(step2, "2.  Open your profile menu (top-right), choose \"API Key\", copy it and paste it below:");
        step2.Margin = new Padding(0, 0, 0, 12);
        keyCard.Controls.Add(step2);

        _apiKeyBox = new FieldBox { Margin = new Padding(0, 0, 0, 12) };
        _apiKeyBox.Box.UseSystemPasswordChar = true;
        keyCard.Controls.Add(_apiKeyBox);

        var showKey = new ThemedCheckBox { Margin = new Padding(0) };
        Loc.Bind(showKey, "Show key");
        showKey.CheckedChanged += (s, e) => _apiKeyBox.Box.UseSystemPasswordChar = !showKey.Checked;
        keyCard.Controls.Add(showKey);
        root.Controls.Add(keyCard);

        // ---------- Card 2: monitoring ----------
        var watchCard = new Card { Margin = new Padding(0, 0, 0, 12) };
        watchCard.Controls.Add(Section("Monitoring"));

        var folderCaption = Theme.MakeLabel("", TextRole.Caps);
        Loc.Bind(folderCaption, "Folders to watch");
        folderCaption.Margin = new Padding(0, 12, 0, 8);
        watchCard.Controls.Add(folderCaption);

        // All rows exist from the start and are only shown or hidden: controls added after autoscaling
        // would keep their unscaled margins on a high-DPI screen.
        for (int i = 0; i < MaxFolders; i++)
        {
            int index = i;
            var row = new TableLayoutPanel
            {
                ColumnCount = 2, RowCount = 1, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 8)
            };
            row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            var box = new FieldBox { Margin = new Padding(0, 0, 8, 0) };
            box.Box.ReadOnly = true;
            var remove = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0), Anchor = AnchorStyles.Left };
            Loc.Bind(remove, "Remove");
            remove.Click += (s, e) => { _folders.RemoveAt(index); ShowFolders(); };
            row.Controls.Add(box, 0, 0);
            row.Controls.Add(remove, 1, 0);
            watchCard.Controls.Add(row);
            _folderRows.Add((row, box, remove));
        }
        _addFolder = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 0, 12), Anchor = AnchorStyles.Left };
        Loc.Bind(_addFolder, "Add folder...");
        _addFolder.Click += (s, e) => AddFolder();
        watchCard.Controls.Add(_addFolder);

        _subfoldersCheck = new ThemedCheckBox
        {
            Margin = new Padding(0, 0, 0, 12)
        };
        Loc.Bind(_subfoldersCheck, "Include subfolders (catches exes extracted from zip files)");
        watchCard.Controls.Add(_subfoldersCheck);

        var typesCaption = Theme.MakeLabel("", TextRole.Caps);
        Loc.Bind(typesCaption, "File types to scan");
        typesCaption.Margin = new Padding(0, 0, 0, 8);
        watchCard.Controls.Add(typesCaption);

        _extExe = new ThemedCheckBox
        {
            Checked = true, Enabled = false,
            Margin = new Padding(0, 0, 0, 8)
        };
        Loc.Bind(_extExe, ".exe, .msi, .scr  (programs, always scanned)");
        watchCard.Controls.Add(_extExe);
        ThemedCheckBox TypeBox(string text, int gap)
        {
            var box = new ThemedCheckBox { Margin = new Padding(0, 0, 0, gap) };
            Loc.Bind(box, text);
            watchCard.Controls.Add(box);
            return box;
        }
        _extScripts = TypeBox(".bat, .cmd, .ps1, .vbs, .js, .lnk  (scripts and shortcuts, not in subfolders)", 8);
        _extIso = TypeBox(".iso  (disc images)", 8);
        _extZip = TypeBox(".zip  (checks the programs inside)", 0);
        root.Controls.Add(watchCard);

        // ---------- Card 3: protection ----------
        var protectCard = new Card { Margin = new Padding(0, 0, 0, 12) };
        protectCard.Controls.Add(ToggleRow("Malware rules on this PC",
            "Also compares files with YARA Forge rules, even offline.", out _rules));
        var stateRow = new TableLayoutPanel
        {
            ColumnCount = 2, RowCount = 1, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Dock = DockStyle.Fill, Margin = new Padding(0, 8, 0, 0)
        };
        stateRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        stateRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _rulesState = Theme.MakeLabel("", TextRole.Muted);
        _rulesState.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        _rulesState.Margin = new Padding(0);
        _rulesUpdate = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(16, 0, 0, 0), Anchor = AnchorStyles.Right };
        _rulesUpdate.Click += (s, e) => _ = Task.Run(() => YaraRules.UpdateAsync(asked: true));
        stateRow.Controls.Add(_rulesState, 0, 0);
        stateRow.Controls.Add(_rulesUpdate, 1, 0);
        protectCard.Controls.Add(stateRow);
        ShowRules();
        void RulesChanged() { if (IsHandleCreated && !IsDisposed) try { BeginInvoke(ShowRules); } catch (InvalidOperationException) { } }   // background thread
        YaraRules.Changed += RulesChanged;
        FormClosed += (s, e) => YaraRules.Changed -= RulesChanged;

        var quarantineRow = ToggleRow("Quarantine dangerous files",
            "Moves files rated DANGER to a safe place where they can't run.", out _quarantine);
        quarantineRow.Margin = new Padding(0, 16, 0, 0);
        protectCard.Controls.Add(quarantineRow);
        var menuRow = ToggleRow("Right-click menu", "Adds \"Scan with VT Watcher\" to files in Explorer.", out _explorerMenu);
        menuRow.Margin = new Padding(0, 16, 0, 0);
        protectCard.Controls.Add(menuRow);
        var startRow = ToggleRow("Start with Windows", "Runs quietly in the tray when you log in.", out _startup);
        startRow.Margin = new Padding(0, 16, 0, 0);
        protectCard.Controls.Add(startRow);
        root.Controls.Add(protectCard);

        // ---------- Card 4: appearance ----------
        var themeCard = new Card { Margin = new Padding(0, 0, 0, 16) };
        themeCard.Controls.Add(ChoiceRow("Appearance", "System follows your Windows app mode.", _themeButtons,
            new[] { (ThemeMode.System, "System"), (ThemeMode.Light, "Light"), (ThemeMode.Dark, "Dark") }, ChooseTheme));
        var languageRow = ChoiceRow("Language", "System follows your Windows language.", _languageButtons,
            // Language names stay in their own language so anyone can find theirs.
            new[] { (AppLanguage.System, "System"), (AppLanguage.English, "English"), (AppLanguage.French, "Français") }, ChooseLanguage);
        languageRow.Margin = new Padding(0, 16, 0, 0);
        themeCard.Controls.Add(languageRow);
        root.Controls.Add(themeCard);

        // ---------- Footer: status + actions ----------
        var footer = new TableLayoutPanel
        {
            ColumnCount = 2,
            RowCount = 1,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill,
            Padding = new Padding(20, 12, 20, 16),
            Margin = new Padding(0)
        };
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _statusBadge = new StatusBadge { Anchor = AnchorStyles.Left, Margin = new Padding(0) };
        footer.Controls.Add(_statusBadge, 0, 0);

        var actions = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = false,
            FlowDirection = FlowDirection.LeftToRight,
            Margin = new Padding(0),
            Anchor = AnchorStyles.Right
        };
        var testBtn = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        Loc.Bind(testBtn, "Test Notification");
        testBtn.Click += (s, e) => TestNotification();
        var cancelBtn = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        Loc.Bind(cancelBtn, "Cancel");
        cancelBtn.Click += (s, e) => Close();
        var saveBtn = new RoundedButton { Kind = ButtonKind.Primary, Margin = new Padding(0) };
        Loc.Bind(saveBtn, "Save");
        saveBtn.Click += (s, e) => SaveAndClose();
        actions.Controls.Add(testBtn);
        actions.Controls.Add(cancelBtn);
        actions.Controls.Add(saveBtn);
        footer.Controls.Add(actions, 1, 0);
        outer.Controls.Add(footer, 0, 2);

        _saveBtn = saveBtn;
        AcceptButton = saveBtn;
        ResumeLayout(false);
        PerformLayout();

        void Fit()
        {
            var cards = root.GetPreferredSize(Size.Empty);
            var foot = footer.GetPreferredSize(Size.Empty);
            int width = Math.Max(Math.Max(cards.Width, foot.Width), MinimumSize.Width);
            int height = header.GetPreferredSize(Size.Empty).Height + cards.Height + foot.Height;
            var area = Screen.FromControl(this).WorkingArea;
            int maxHeight = area.Height - (Height - ClientSize.Height);
            if (height > maxHeight)
            {
                height = maxHeight;
                width += SystemInformation.GetVerticalScrollBarWidthForDpi(DeviceDpi);
            }
            ClientSize = new Size(Math.Min(width, area.Width - (Width - ClientSize.Width)), height);
            CenterToScreen();   // StartPosition centered the pre-resize size; re-center now that the real height is known
        }
        Load += (s, e) => Fit();
        _fit = () => { if (IsHandleCreated) Fit(); };

        void LanguageChanged() { UpdateStatus(); ShowRules(); if (IsHandleCreated) Fit(); }   // text lengths differ
        Loc.Changed += LanguageChanged;
        FormClosed += (s, e) => Loc.Changed -= LanguageChanged;
    }

    /// <summary>Title + help text on the left, a segmented selector on the right.</summary>
    private static TableLayoutPanel ChoiceRow<T>(string title, string help, Dictionary<T, RoundedButton> buttons,
        (T Value, string Text)[] options, Action<T> choose) where T : notnull
    {
        var row = new TableLayoutPanel
        {
            ColumnCount = 2, RowCount = 1, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill, Margin = new Padding(0)
        };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var text = new TableLayoutPanel
        {
            ColumnCount = 1, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Anchor = AnchorStyles.Left, Margin = new Padding(0)
        };
        text.Controls.Add(Section(title));
        var helpLabel = Theme.MakeLabel(help, TextRole.Muted);
        helpLabel.Margin = new Padding(0, 4, 0, 0);
        Loc.Bind(helpLabel, help);
        text.Controls.Add(helpLabel);
        row.Controls.Add(text, 0, 0);

        var segments = new FlowLayoutPanel
        {
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = false,
            FlowDirection = FlowDirection.LeftToRight, Anchor = AnchorStyles.Right, Margin = new Padding(0)
        };
        foreach (var (value, label) in options)
        {
            var b = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(8, 0, 0, 0) };
            Loc.Bind(b, label);
            b.Click += (s, e) => choose(value);
            buttons[value] = b;
            segments.Controls.Add(b);
        }
        row.Controls.Add(segments, 1, 0);
        return row;
    }

    /// <summary>Title + help text on the left, a switch on the right. Clicking the text works too.</summary>
    private static TableLayoutPanel ToggleRow(string title, string help, out ToggleSwitch toggle)
    {
        var row = new TableLayoutPanel
        {
            ColumnCount = 2, RowCount = 2, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill, Margin = new Padding(0)
        };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var titleLabel = Section(title);
        var helpLabel = Theme.MakeLabel(help, TextRole.Muted);
        helpLabel.Margin = new Padding(0, 4, 0, 0);
        Loc.Bind(helpLabel, help);

        var sw = new ToggleSwitch { Anchor = AnchorStyles.Right, Margin = new Padding(16, 0, 0, 0) };
        void Name() { sw.AccessibleName = Loc.T(title); sw.AccessibleDescription = Loc.T(help); }
        Name();
        Loc.Changed += Name;
        sw.Disposed += (s, e) => Loc.Changed -= Name;
        foreach (var l in new[] { titleLabel, helpLabel }) l.Click += (s, e) => sw.Checked = !sw.Checked;

        row.Controls.Add(titleLabel, 0, 0);
        row.Controls.Add(helpLabel, 0, 1);
        row.Controls.Add(sw, 1, 0);
        row.SetRowSpan(sw, 2);
        toggle = sw;
        return row;
    }

    private static Label Section(string text)
    {
        var l = Theme.MakeLabel(text, TextRole.Section);
        Loc.Bind(l, text);
        return l;
    }

    private void ChooseTheme(ThemeMode mode)
    {
        _config.ThemeMode = mode;
        try { _config.Save(); } catch { /* non-fatal: theme still applies for this session */ }
        Theme.SetMode(mode);
        UpdateThemeButtons();
    }

    private void ChooseLanguage(AppLanguage language)
    {
        _config.Language = language;
        try { _config.Save(); } catch { /* non-fatal: still applies for this session */ }
        Loc.SetMode(language);
        UpdateThemeButtons();
    }

    private void ShowRules()
    {
        if (IsDisposed) return;
        _rulesState.Text = YaraRules.Describe();
        _rulesUpdate.Text = Loc.T(YaraRules.Available ? "Update rules" : "Download now");
        _rulesUpdate.Enabled = !YaraRules.Busy;
    }

    public void UpdateStatus()
    {
        var (tier, text) = _status();
        _statusBadge.SetTier(tier, text);
    }

    private void UpdateThemeButtons()
    {
        foreach (var (mode, btn) in _themeButtons) btn.Selected = mode == Theme.Mode;
        foreach (var (language, btn) in _languageButtons) btn.Selected = language == Loc.Mode;
    }

    private void LoadFromConfig()
    {
        _apiKeyBox.Text = _config.GetApiKeyPlain();
        _folders.Clear();
        _folders.AddRange(_config.WatchFolders);
        ShowFolders();
        _subfoldersCheck.Checked = _config.IncludeSubfolders;
        _extScripts.Checked = FileTypes.Scripts.All(_config.Extensions.Contains);
        _extIso.Checked = FileTypes.DiscImages.All(_config.Extensions.Contains);
        _extZip.Checked = FileTypes.Zips.All(_config.Extensions.Contains);
        _rules.Checked = _config.LocalRules;
        _quarantine.Checked = _config.QuarantineDangerous;
        _explorerMenu.Checked = _config.ExplorerMenu;
        _startup.Checked = _config.StartWithWindows && !StartupEntry.BlockedByUser();
        UpdateStatus();
        UpdateThemeButtons();
    }

    private async void SaveAndClose()
    {
        if (_checkingKey) return;
        if (string.IsNullOrWhiteSpace(_apiKeyBox.Text))
        {
            MessageBox.Show(this, Loc.T("Please paste your VirusTotal API key before saving."),
                Loc.T("API key required"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var key = _apiKeyBox.Text.Trim();
        if (key != _config.GetApiKeyPlain())
        {
            _checkingKey = true;
            _saveBtn.Enabled = false;
            _statusBadge.SetTier(VerdictTier.Skipped, Loc.T("Checking the key..."));
            bool? accepted;
            try { accepted = await new VtClient(key).CheckKeyAsync(); }
            catch (Exception ex) { Logger.Log($"Key check: {ex.Message}"); accepted = null; }   // e.g. pasted text that is no valid header
            _checkingKey = false;
            if (IsDisposed) return;   // closed with Cancel meanwhile
            _saveBtn.Enabled = true;
            UpdateStatus();
            if (accepted == false)
            {
                MessageBox.Show(this, Loc.T("VirusTotal doesn't accept this API key. Copy it again from your VirusTotal profile and paste the whole key."),
                    Loc.T("API key rejected"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
                _apiKeyBox.Box.Focus();
                _apiKeyBox.Box.SelectAll();
                return;
            }
            if (accepted == null)
                MessageBox.Show(this, Loc.T("VirusTotal can't be reached right now, so the key could not be checked. It is saved anyway."),
                    "VT Watcher", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        _config.SetApiKeyPlain(key);
        _config.WatchFolders = _folders.ToList();
        _config.IncludeSubfolders = _subfoldersCheck.Checked;

        var extensions = FileTypes.Programs.ToList();
        if (_extScripts.Checked) extensions.AddRange(FileTypes.Scripts);
        if (_extIso.Checked) extensions.AddRange(FileTypes.DiscImages);
        if (_extZip.Checked) extensions.AddRange(FileTypes.Zips);
        _config.LocalRules = _rules.Checked;
        _config.QuarantineDangerous = _quarantine.Checked;
        _config.ExplorerMenu = _explorerMenu.Checked;
        _config.StartWithWindows = _startup.Checked;
        if (_startup.Checked) StartupEntry.Unblock();
        _config.Extensions = extensions;

        _config.Save();
        SettingsSaved?.Invoke();
        Close();
    }

    private void ShowFolders()
    {
        for (int i = 0; i < _folderRows.Count; i++)
        {
            var (row, box, remove) = _folderRows[i];
            row.Visible = i < _folders.Count;
            box.Text = i < _folders.Count ? _folders[i] : "";
            remove.Enabled = _folders.Count > 1;   // watching nothing at all makes no sense
        }
        _addFolder.Visible = _folders.Count < MaxFolders;
        _fit();
    }

    private void AddFolder()
    {
        using var dlg = new FolderBrowserDialog { SelectedPath = _folders.LastOrDefault() ?? "" };
        if (dlg.ShowDialog(this) != DialogResult.OK || _folders.Contains(dlg.SelectedPath, StringComparer.OrdinalIgnoreCase)) return;
        _folders.Add(dlg.SelectedPath);
        ShowFolders();
    }

    private void TestNotification()
    {
        TrayAppContext.ShowBalloon(Loc.T("VT Watcher test"), Loc.T("If you can see this, notifications are working."));
    }

    private static void OpenUrl(string url)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch { }
    }
}
