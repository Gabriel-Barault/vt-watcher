namespace VTWatcherApp;

public class SettingsForm : Form
{
    private readonly AppConfig _config;
    private readonly Icon _appIcon;
    public event Action? SettingsSaved;

    private FieldBox _apiKeyBox = null!;
    private FieldBox _folderBox = null!;
    private ThemedCheckBox _subfoldersCheck = null!;
    private ThemedCheckBox _extExe = null!;
    private ThemedCheckBox _extMsi = null!;
    private StatusBadge _statusBadge = null!;
    private readonly Dictionary<ThemeMode, RoundedButton> _themeButtons = new();
    private readonly Dictionary<AppLanguage, RoundedButton> _languageButtons = new();

    public SettingsForm(AppConfig config, Icon appIcon)
    {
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
        Loc.Bind(folderCaption, "Folder to watch");
        folderCaption.Margin = new Padding(0, 12, 0, 8);
        watchCard.Controls.Add(folderCaption);

        var folderRow = new TableLayoutPanel
        {
            ColumnCount = 2,
            RowCount = 1,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 0, 0, 12)
        };
        folderRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        folderRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _folderBox = new FieldBox { Margin = new Padding(0, 0, 8, 0) };
        _folderBox.Box.ReadOnly = true;
        var browseBtn = new RoundedButton
        {
            Kind = ButtonKind.Outline, Margin = new Padding(0), Anchor = AnchorStyles.Left
        };
        Loc.Bind(browseBtn, "Browse...");
        browseBtn.Click += (s, e) =>
        {
            using var dlg = new FolderBrowserDialog { SelectedPath = _folderBox.Text };
            if (dlg.ShowDialog() == DialogResult.OK)
                _folderBox.Text = dlg.SelectedPath;
        };
        folderRow.Controls.Add(_folderBox, 0, 0);
        folderRow.Controls.Add(browseBtn, 1, 0);
        watchCard.Controls.Add(folderRow);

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
        Loc.Bind(_extExe, ".exe  (programs, always scanned)");
        watchCard.Controls.Add(_extExe);
        _extMsi = new ThemedCheckBox { Margin = new Padding(0) };
        Loc.Bind(_extMsi, ".msi  (installers)");
        watchCard.Controls.Add(_extMsi);
        root.Controls.Add(watchCard);

        // ---------- Card 3: appearance ----------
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

        void LanguageChanged() { UpdateStatus(); if (IsHandleCreated) Fit(); }   // text lengths differ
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

    private void UpdateStatus() => _statusBadge.SetState(_config.HasApiKey(),
        Loc.T(_config.HasApiKey() ? "Active and scanning" : "Not configured - scanning paused"));

    private void UpdateThemeButtons()
    {
        foreach (var (mode, btn) in _themeButtons) btn.Selected = mode == Theme.Mode;
        foreach (var (language, btn) in _languageButtons) btn.Selected = language == Loc.Mode;
    }

    private void LoadFromConfig()
    {
        _apiKeyBox.Text = _config.GetApiKeyPlain();
        _folderBox.Text = _config.WatchFolder;
        _subfoldersCheck.Checked = _config.IncludeSubfolders;
        _extMsi.Checked = _config.Extensions.Contains(".msi");
        UpdateStatus();
        UpdateThemeButtons();
    }

    private void SaveAndClose()
    {
        if (string.IsNullOrWhiteSpace(_apiKeyBox.Text))
        {
            MessageBox.Show(this, Loc.T("Please paste your VirusTotal API key before saving."),
                Loc.T("API key required"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        _config.SetApiKeyPlain(_apiKeyBox.Text.Trim());
        _config.WatchFolder = _folderBox.Text;
        _config.IncludeSubfolders = _subfoldersCheck.Checked;

        var extensions = new List<string> { ".exe" };
        if (_extMsi.Checked) extensions.Add(".msi");
        _config.Extensions = extensions;

        _config.Save();
        SettingsSaved?.Invoke();
        Close();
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
