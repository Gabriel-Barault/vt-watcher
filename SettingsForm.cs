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
        Text = "VT Watcher - Settings";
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
            Text = "1.  Create a free VirusTotal account",
            AutoSize = true,
            Margin = new Padding(0, 8, 0, 4),
            Font = Theme.FontBody,
            LinkBehavior = LinkBehavior.HoverUnderline
        };
        step1.LinkClicked += (s, e) => OpenUrl("https://www.virustotal.com/gui/join-us");
        keyCard.Controls.Add(step1);

        var step2 = Theme.MakeLabel("2.  Open your profile menu (top-right), choose \"API Key\", copy it and paste it below:", TextRole.Muted);
        step2.Margin = new Padding(0, 0, 0, 12);
        keyCard.Controls.Add(step2);

        _apiKeyBox = new FieldBox { Margin = new Padding(0, 0, 0, 12) };
        _apiKeyBox.Box.UseSystemPasswordChar = true;
        keyCard.Controls.Add(_apiKeyBox);

        var showKey = new ThemedCheckBox { Text = "Show key", Margin = new Padding(0) };
        showKey.CheckedChanged += (s, e) => _apiKeyBox.Box.UseSystemPasswordChar = !showKey.Checked;
        keyCard.Controls.Add(showKey);
        root.Controls.Add(keyCard);

        // ---------- Card 2: monitoring ----------
        var watchCard = new Card { Margin = new Padding(0, 0, 0, 12) };
        watchCard.Controls.Add(Section("Monitoring"));

        var folderCaption = Theme.MakeLabel("Folder to watch", TextRole.Caps);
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
            Text = "Browse...", Kind = ButtonKind.Outline, Margin = new Padding(0), Anchor = AnchorStyles.Left
        };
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
            Text = "Include subfolders (catches exes extracted from zip files)",
            Margin = new Padding(0, 0, 0, 12)
        };
        watchCard.Controls.Add(_subfoldersCheck);

        var typesCaption = Theme.MakeLabel("File types to scan", TextRole.Caps);
        typesCaption.Margin = new Padding(0, 0, 0, 8);
        watchCard.Controls.Add(typesCaption);

        _extExe = new ThemedCheckBox
        {
            Text = ".exe  (programs, always scanned)", Checked = true, Enabled = false,
            Margin = new Padding(0, 0, 0, 8)
        };
        watchCard.Controls.Add(_extExe);
        _extMsi = new ThemedCheckBox { Text = ".msi  (installers)", Margin = new Padding(0) };
        watchCard.Controls.Add(_extMsi);
        root.Controls.Add(watchCard);

        // ---------- Card 3: appearance ----------
        var themeCard = new Card { Margin = new Padding(0, 0, 0, 16) };
        var themeRow = new TableLayoutPanel
        {
            ColumnCount = 2, RowCount = 1, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill, Margin = new Padding(0)
        };
        themeRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        themeRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var themeText = new TableLayoutPanel
        {
            ColumnCount = 1, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Anchor = AnchorStyles.Left, Margin = new Padding(0)
        };
        themeText.Controls.Add(Section("Appearance"));
        var themeHelp = Theme.MakeLabel("System follows your Windows app mode.", TextRole.Muted);
        themeHelp.Margin = new Padding(0, 4, 0, 0);
        themeText.Controls.Add(themeHelp);
        themeRow.Controls.Add(themeText, 0, 0);

        var segRow = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = false,
            FlowDirection = FlowDirection.LeftToRight,
            Anchor = AnchorStyles.Right,
            Margin = new Padding(0)
        };
        foreach (var mode in new[] { ThemeMode.System, ThemeMode.Light, ThemeMode.Dark })
        {
            var b = new RoundedButton { Text = mode.ToString(), Kind = ButtonKind.Outline, Margin = new Padding(8, 0, 0, 0) };
            var m = mode;
            b.Click += (s, e) => ChooseTheme(m);
            _themeButtons[mode] = b;
            segRow.Controls.Add(b);
        }
        themeRow.Controls.Add(segRow, 1, 0);
        themeCard.Controls.Add(themeRow);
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
        var testBtn = new RoundedButton { Text = "Test Notification", Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        testBtn.Click += (s, e) => TestNotification();
        var cancelBtn = new RoundedButton { Text = "Cancel", Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        cancelBtn.Click += (s, e) => Close();
        var saveBtn = new RoundedButton { Text = "Save", Kind = ButtonKind.Primary, Margin = new Padding(0) };
        saveBtn.Click += (s, e) => SaveAndClose();
        actions.Controls.Add(testBtn);
        actions.Controls.Add(cancelBtn);
        actions.Controls.Add(saveBtn);
        footer.Controls.Add(actions, 1, 0);
        outer.Controls.Add(footer, 0, 2);

        AcceptButton = saveBtn;
        ResumeLayout(false);
        PerformLayout();

        Load += (s, e) =>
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
        };
    }

    private static Label Section(string text)
    {
        var l = Theme.MakeLabel(text, TextRole.Section);
        return l;
    }

    private void ChooseTheme(ThemeMode mode)
    {
        _config.ThemeMode = mode;
        try { _config.Save(); } catch { /* non-fatal: theme still applies for this session */ }
        Theme.SetMode(mode);
        UpdateThemeButtons();
    }

    private void UpdateThemeButtons()
    {
        foreach (var (mode, btn) in _themeButtons) btn.Selected = mode == Theme.Mode;
    }

    private void LoadFromConfig()
    {
        _apiKeyBox.Text = _config.GetApiKeyPlain();
        _folderBox.Text = _config.WatchFolder;
        _subfoldersCheck.Checked = _config.IncludeSubfolders;
        _extMsi.Checked = _config.Extensions.Contains(".msi");
        _statusBadge.SetState(_config.HasApiKey(), _config.HasApiKey()
            ? "Active and scanning"
            : "Not configured - scanning paused");
        UpdateThemeButtons();
    }

    private void SaveAndClose()
    {
        if (string.IsNullOrWhiteSpace(_apiKeyBox.Text))
        {
            MessageBox.Show(this, "Please paste your VirusTotal API key before saving.",
                "API key required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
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
        TrayAppContext.ShowBalloon("VT Watcher test", "If you can see this, notifications are working.", _appIcon);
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
