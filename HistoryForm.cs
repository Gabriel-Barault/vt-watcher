using System.Drawing.Drawing2D;

namespace VTWatcherApp;

public class HistoryForm : Form
{
    private readonly Icon _appIcon;
    private DoubleBufferedDataGridView _grid = null!;
    private List<HistoryEntry> _entries = new();
    private Label _totalNum = null!, _cleanNum = null!, _flaggedNum = null!, _uncheckedNum = null!;
    private RoundedButton _openLinkBtn = null!, _recheckBtn = null!, _quarantineBtn = null!;
    private readonly Action<HistoryEntry> _recheck;
    private DetailsPanel _details = null!;
    private Label _detailsText = null!;
    private TableLayoutPanel _content = null!;
    private FlowLayoutPanel _stats = null!, _buttons = null!;
    private bool _shown;

    public HistoryForm(Icon appIcon, Action<HistoryEntry> recheck)
    {
        _recheck = recheck;
        _appIcon = appIcon;
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint
            | ControlStyles.OptimizedDoubleBuffer, true);
        DoubleBuffered = true;
        BuildUi();
        LoadEntries();
        Theme.Bind(this);
        Theme.Changed += OnThemeChanged;
        Loc.Changed += OnLanguageChanged;
        // Changes come from scan threads.
        void OnStoreChanged() { if (IsHandleCreated && !IsDisposed) try { BeginInvoke(LoadEntries); } catch (InvalidOperationException) { } }
        HistoryStore.Changed += OnStoreChanged;
        Quarantine.Changed += OnStoreChanged;
        FormClosed += (s, e) =>
        {
            Theme.Changed -= OnThemeChanged;
            Loc.Changed -= OnLanguageChanged;
            HistoryStore.Changed -= OnStoreChanged;
            Quarantine.Changed -= OnStoreChanged;
        };
    }

    private void OnLanguageChanged()
    {
        if (IsDisposed) return;
        ColumnTitles();
        LoadEntries();
    }

    private void ColumnTitles()
    {
        _grid.Columns["Time"]!.HeaderText = Loc.T("SCANNED");
        _grid.Columns["File"]!.HeaderText = Loc.T("FILE");
        _grid.Columns["Verdict"]!.HeaderText = Loc.T("RESULT");
    }

    private void OnThemeChanged()
    {
        if (IsDisposed) return;
        _grid.ApplyTheme();
        _grid.Invalidate();
        UpdateDetails();
    }

    private Card StatCard(string caption, string role, out Label number)
    {
        var card = new Card(new Padding(20, 16, 20, 16)) { Margin = new Padding(0, 0, 16, 0) };
        var title = Theme.MakeLabel(caption, TextRole.Caps);
        Loc.Bind(title, caption);
        card.Controls.Add(title);
        number = Theme.MakeLabel("0", role);
        number.Font = Theme.FontStat;
        number.Margin = new Padding(0, 4, 0, 0);
        card.Controls.Add(number);
        return card;
    }

    private void BuildUi()
    {
        SuspendLayout();   // see SettingsForm: autoscale must run after children are added
        Loc.Bind(this, "VT Watcher - Scan History");
        Icon = _appIcon;
        FormBorderStyle = FormBorderStyle.Sizable;
        MaximizeBox = true;
        MinimizeBox = true;
        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterScreen;
        Font = Theme.FontBody;
        ClientSize = new Size(980, 620);
        MinimumSize = new Size(700, 480);

        // The DPI-scaled default size can exceed the screen, which put the buttons behind the taskbar.
        Load += (s, e) =>
        {
            var area = Screen.FromControl(this).WorkingArea.Size;
            MinimumSize = new Size(Math.Min(MinimumSize.Width, area.Width), Math.Min(MinimumSize.Height, area.Height));
            Size = new Size(Math.Min(Width, area.Width), Math.Min(Height, area.Height));
            CenterToScreen();
        };

        // Only Hide() on minimize - touching ShowInTaskbar here causes infinite Resize recursion.
        Resize += (s, e) =>
        {
            if (WindowState == FormWindowState.Minimized) Hide();
        };

        var outer = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2
        };
        outer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        outer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        outer.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        Controls.Add(outer);

        outer.Controls.Add(new BrandHeader(_appIcon, "Scan History", "Your last 100 VirusTotal scans", iconSize: 32));

        var content = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 4,
            Padding = new Padding(20)
        };
        content.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        content.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        // Details row: absolute height (real value assigned in Shown) so it can never swallow the grid's row.
        content.RowStyles.Add(new RowStyle(SizeType.Absolute, 10));
        content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        outer.Controls.Add(content);
        _content = content;
        // Only from Shown on: FontBody.Height is already in device pixels, and a ctor-time absolute row
        // height would get DPI-scaled a second time by AutoScaleMode.Dpi (it grew to ~2.5x and starved the grid).
        Shown += (s, e) => { _shown = true; FitRows(); };
        content.SizeChanged += (s, e) => FitRows();

        // ---------- summary stat cards ----------
        var stats = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = false,
            FlowDirection = FlowDirection.LeftToRight,
            Margin = new Padding(0, 0, 0, 16)
        };
        var c1 = StatCard("Total scans", "", out _totalNum);
        var c2 = StatCard("Clean", TextRole.Accent, out _cleanNum);
        var c3 = StatCard("Flagged (any tier)", TextRole.Danger, out _flaggedNum);
        var c4 = StatCard("Not checked", "", out _uncheckedNum);
        foreach (var c in new[] { c1, c2, c3, c4 }) { c.Dock = DockStyle.None; c.MinimumSize = new Size(150, 0); stats.Controls.Add(c); }
        content.Controls.Add(stats, 0, 0);
        _stats = stats;

        // ---------- grid inside a bordered card ----------
        var gridCard = new Card(new Padding(1)) { Margin = new Padding(0, 0, 0, 16) };
        gridCard.AutoSize = false;
        gridCard.RowCount = 1;
        gridCard.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        _grid = new DoubleBufferedDataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            MultiSelect = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            RowHeadersVisible = false,
            ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize,
            Margin = new Padding(0)
        };
        _grid.RowTemplate.Height = (int)(Theme.FontBody.Height * 2.9);

        _grid.Columns.Add("Time", "");
        _grid.Columns.Add("File", "");
        _grid.Columns.Add("Verdict", "");
        ColumnTitles();
        _grid.Columns["Time"]!.FillWeight = 20;
        _grid.Columns["File"]!.FillWeight = 45;
        _grid.Columns["Verdict"]!.FillWeight = 35;
        var sampleWidth = TextRenderer.MeasureText("2026-12-17 16:33", Theme.FontBody).Width;
        _grid.Columns["Time"]!.MinimumWidth = sampleWidth + 40;
        // Read-only log, not a spreadsheet: sorting would reorder rows but not _entries (row-index based
        // verdict painting / double-click link), and manual column resize fights Fill auto-sizing.
        foreach (DataGridViewColumn col in _grid.Columns)
        {
            col.SortMode = DataGridViewColumnSortMode.NotSortable;
            col.Resizable = DataGridViewTriState.False;
        }
        _grid.AllowUserToResizeColumns = false;
        _grid.CellDoubleClick += (s, e) => OpenSelectedLink();
        _grid.CellFormatting += (s, e) =>
        {
            // Date column is secondary information.
            if (e.ColumnIndex == _grid.Columns["Time"]!.Index) e.CellStyle!.ForeColor = Theme.MutedForeground;
            if (e.ColumnIndex == _grid.Columns["File"]!.Index && e.RowIndex >= _entries.Count)
                e.CellStyle!.ForeColor = Theme.MutedForeground;   // "No scans yet" placeholder row
        };
        _grid.CellPainting += PaintVerdictCell;
        gridCard.Controls.Add(_grid, 0, 0);
        content.Controls.Add(gridCard, 0, 1);
        _grid.SelectionChanged += (s, e) => UpdateDetails();

        // ---------- details panel for the selected scan ("Why?") ----------
        _details = new DetailsPanel
        {
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 0, 0, 16), Padding = new Padding(16, 12, 16, 12)
        };
        _detailsText = new Label { AutoSize = true, Location = new Point(16, 12), Font = Theme.FontBody };
        _details.Controls.Add(_detailsText);
        _details.Resize += (s, e) => _detailsText.MaximumSize = new Size(Math.Max(100,
            _details.Width - _details.Padding.Horizontal - SystemInformation.VerticalScrollBarWidth), 0);
        content.Controls.Add(_details, 0, 2);

        // ---------- actions ----------
        var buttonRow = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = false,
            FlowDirection = FlowDirection.LeftToRight,
            Margin = new Padding(0)
        };
        var openLinkBtn = new RoundedButton { Kind = ButtonKind.Primary, Margin = new Padding(0, 0, 8, 0) };
        openLinkBtn.Click += (s, e) => OpenSelectedLink();
        _openLinkBtn = openLinkBtn;
        _recheckBtn = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        _recheckBtn.Click += (s, e) => { if (Selected is { } entry) _recheck(entry); };
        _quarantineBtn = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        _quarantineBtn.Click += (s, e) => QuarantineSelected();
        var clearBtn = new RoundedButton { Kind = ButtonKind.DangerOutline, Margin = new Padding(0) };
        clearBtn.Click += (s, e) =>
        {
            var confirm = MessageBox.Show(this, Loc.T("Clear all scan history?"), "VT Watcher",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (confirm == DialogResult.Yes)
            {
                HistoryStore.Clear();
                LoadEntries();
            }
        };
        Loc.Bind(openLinkBtn, "Open VirusTotal Report");
        Loc.Bind(_recheckBtn, "Check again");
        Loc.Bind(_quarantineBtn, "Move to quarantine");
        Loc.Bind(clearBtn, "Clear History");
        buttonRow.Controls.Add(openLinkBtn);
        buttonRow.Controls.Add(_recheckBtn);
        buttonRow.Controls.Add(_quarantineBtn);
        buttonRow.Controls.Add(clearBtn);
        content.Controls.Add(buttonRow, 0, 3);
        _buttons = buttonRow;
        ResumeLayout(false);
        PerformLayout();
    }

    /// <summary>
    /// The grid's row is the only Percent row, so it gets whatever the other rows leave over - on a short
    /// window (high DPI, small screen) that was 0px and the history looked empty. Reserve room for the
    /// header + 3 scans first: shrink the details panel (it scrolls), then drop the stat cards.
    /// </summary>
    private void FitRows()
    {
        if (!_shown || WindowState == FormWindowState.Minimized) return;
        int line = Theme.FontBody.Height;
        int detailsFull = (int)(line * 6.9) + 16;
        int detailsMin = line * 2 + _details.Padding.Vertical + _details.Margin.Vertical;
        var card = _grid.Parent!;
        int gridMin = _grid.ColumnHeadersHeight + _grid.RowTemplate.Height * 3
            + card.Padding.Vertical + card.Margin.Vertical;
        int statsHeight = _stats.PreferredSize.Height + _stats.Margin.Vertical;
        int room = _content.ClientSize.Height - _content.Padding.Vertical
            - _buttons.PreferredSize.Height - _buttons.Margin.Vertical;

        bool showStats = room - statsHeight >= gridMin + detailsMin;
        if (showStats) room -= statsHeight;

        _content.SuspendLayout();
        _stats.Visible = showStats;
        _content.RowStyles[2].Height = Math.Clamp(room - gridMin, detailsMin, detailsFull);
        _content.ResumeLayout(true);
    }

    private static Color VerdictColor(HistoryEntry e) => StatusBadge.TierColor(e.ResolvedTier);

    private static bool IsScored(VerdictTier t) => t is VerdictTier.Clean or VerdictTier.LowConfidence
        or VerdictTier.Suspicious or VerdictTier.Malicious;

    /// <summary>Verdict = rounded pill with a colored dot AND a text label (never color alone).</summary>
    private void PaintVerdictCell(object? sender, DataGridViewCellPaintingEventArgs e)
    {
        if (e.RowIndex < 0) return;   // header cells: default painting
        if (e.ColumnIndex != _grid.Columns["Verdict"]!.Index || e.RowIndex >= _entries.Count)
        {
            // Everything except the verdict pill: default content, but we draw the row divider ourselves
            // (the stock border painting rendered heavy 3D-gray cell borders in light mode).
            e.Paint(e.ClipBounds, e.PaintParts & ~DataGridViewPaintParts.Border);
            DrawRowDivider(e);
            e.Handled = true;
            return;
        }
        var entry = _entries[e.RowIndex];
        var color = VerdictColor(entry);
        bool selected = (e.State & DataGridViewElementStates.Selected) != 0;
        var cellBg = selected ? _grid.SelectionFill : Theme.Card;

        e.PaintBackground(e.ClipBounds, selected);
        var g = e.Graphics!;
        // The Graphics object is shared with the grid's own painting of later cells - never leave
        // AntiAlias switched on (it turned the stock 1px lines into blurry 25-50% black lines).
        var gState = g.Save();
        g.SmoothingMode = SmoothingMode.AntiAlias;

        var scored = IsScored(entry.ResolvedTier);
        var font = scored ? Theme.FontLabel : Theme.FontBody;
        var text = entry.VerdictText;
        var textSize = TextRenderer.MeasureText(text, font, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding);
        int dot = Math.Max(6, font.Height / 2 - 1);
        int padX = (int)(font.Height * 0.8), gap = (int)(font.Height * 0.5);
        int pillH = (int)(font.Height * 1.9);
        int pillW = Math.Min(e.CellBounds.Width - 16, padX * 2 + dot + gap + textSize.Width);
        var pill = new Rectangle(e.CellBounds.X + 8, e.CellBounds.Y + (e.CellBounds.Height - pillH) / 2, pillW, pillH);

        using (var path = new GraphicsPath())
        {
            int d = pill.Height;
            path.AddArc(pill.X, pill.Y, d, d, 90, 180);
            path.AddArc(pill.Right - d, pill.Y, d, d, 270, 180);
            path.CloseFigure();
            using var bg = new SolidBrush(Theme.Blend(cellBg, color, scored ? 0.16 : 0.10));
            g.FillPath(bg, path);
        }
        using (var dotBrush = new SolidBrush(color))
            g.FillEllipse(dotBrush, pill.X + padX, pill.Y + (pill.Height - dot) / 2, dot, dot);

        var textColor = scored
            ? (Theme.IsDark ? color : Theme.Blend(color, Color.Black, 0.25))
            : Theme.MutedForeground;
        var textRect = new Rectangle(pill.X + padX + dot + gap, pill.Y, pill.Width - (padX + dot + gap) - 4, pill.Height);
        TextRenderer.DrawText(g, text, font, textRect, textColor,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis);
        g.Restore(gState);
        DrawRowDivider(e);
        e.Handled = true;
    }

    private static void DrawRowDivider(DataGridViewCellPaintingEventArgs e)
    {
        using var pen = new Pen(Theme.Border);
        e.Graphics!.DrawLine(pen, e.CellBounds.Left, e.CellBounds.Bottom - 1, e.CellBounds.Right, e.CellBounds.Bottom - 1);
    }

    private void OpenSelectedLink()
    {
        if (_grid.SelectedRows.Count == 0) return;
        var index = _grid.SelectedRows[0].Index;
        if (index < 0 || index >= _entries.Count) return;
        var entry = _entries[index];
        if (string.IsNullOrWhiteSpace(entry.Link)) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(entry.Link) { UseShellExecute = true });
        }
        catch { /* ignore */ }
    }

    public void LoadEntries()
    {
        if (IsDisposed) return;
        var selected = Selected;
        int firstRow = _grid.FirstDisplayedScrollingRowIndex;
        _entries = HistoryStore.Load();
        _grid.Rows.Clear();
        foreach (var entry in _entries)
        {
            _grid.Rows.Add(entry.Timestamp.ToString("yyyy-MM-dd HH:mm"), entry.FileName, entry.VerdictText);
        }
        if (_entries.Count == 0)
        {
            _grid.Rows.Add("", Loc.T("No scans yet"), "");
        }
        if (selected != null)
        {
            // The list reloads by itself while someone may be reading it: keep their place.
            int row = _entries.FindIndex(e => e.Id == selected.Id && (e.Id.Length > 0 || (e.Timestamp == selected.Timestamp && e.FileName == selected.FileName)));
            if (row >= 0) { _grid.Rows[row].Selected = true; _grid.CurrentCell = _grid.Rows[row].Cells[0]; }
            if (firstRow > 0 && firstRow < _grid.Rows.Count) _grid.FirstDisplayedScrollingRowIndex = firstRow;
        }
        _uncheckedNum.Text = _entries.Count(e => e.ResolvedTier is VerdictTier.Error or VerdictTier.NoKey
            or VerdictTier.TooLarge or VerdictTier.Pending).ToString();
        _totalNum.Text = _entries.Count.ToString();
        _cleanNum.Text = _entries.Count(e => e.ResolvedTier == VerdictTier.Clean).ToString();
        // Flagged = LowConfidence + Suspicious + Malicious combined.
        _flaggedNum.Text = _entries.Count(e => e.ResolvedTier is VerdictTier.LowConfidence
            or VerdictTier.Suspicious or VerdictTier.Malicious).ToString();
        UpdateDetails();
    }

    private HistoryEntry? Selected =>
        _grid.SelectedRows.Count > 0 && _grid.SelectedRows[0].Index is >= 0 and var i && i < _entries.Count ? _entries[i] : null;

    /// <summary>What happened and what comes next, for scans without a verdict.</summary>
    private static string? Explain(HistoryEntry e) => e.Status switch
    {
        "Error" or "NoKey" => TrayAppContext.FailureText(Enum.TryParse<VtFailure>(e.Failure, out var f) ? f : VtFailure.NoKey),
        "Failed" => Loc.T("VirusTotal gave no usable answer. Use Check again to retry."),
        "Pending" => Loc.T("VirusTotal is still analyzing it. The result will appear here by itself."),
        "TooLarge" => Loc.T("The file is over VirusTotal's 650 MB limit."),
        "Incomplete" => Loc.T("Nothing bad was found in what could be checked."),
        "NothingInside" => Loc.T("The zip contains no programs or scripts to check."),
        "NotUploaded" => Loc.T("VirusTotal has never seen this file, and you chose not to upload it."),
        "Missing" => Loc.T("The file was moved or deleted before it could be checked."),
        _ => null
    };

    private void QuarantineSelected()
    {
        if (Selected is not { } entry) return;
        try
        {
            // Needs no confirmation: Restore undoes it.
            var item = Quarantine.Add(entry.FullPath, entry.FileHash, entry.Tier, entry.Link);
            HistoryStore.Update(entry.Id, x => { x.QuarantineId = item.Id; x.QuarantineFailed = false; });
        }
        catch (Exception ex)
        {
            Logger.Log($"Could not quarantine {entry.FullPath}: {ex.Message}");
            MessageBox.Show(this, Loc.T("Could not move {0} to quarantine. Close it if it is open, then try again.", entry.FileName) + "\n\n" + ex.Message,
                "VT Watcher", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void UpdateDetails()
    {
        if (_detailsText == null) return;
        bool exists = Selected is { FullPath.Length: > 0 } s && File.Exists(s.FullPath);
        _openLinkBtn.Enabled = !string.IsNullOrEmpty(Selected?.Link);
        _recheckBtn.Enabled = exists;
        _quarantineBtn.Enabled = exists && Selected!.FileHash.Length > 0
            && Selected.ResolvedTier is VerdictTier.Malicious or VerdictTier.Suspicious or VerdictTier.LowConfidence;
        if (Selected is not { } e)
        {
            _detailsText.Text = Loc.T("Select a scan above to see why it got its verdict (engine hits, community score, tags, YARA).");
            _detailsText.ForeColor = Theme.MutedForeground;
            return;
        }
        _detailsText.ForeColor = Theme.Foreground;
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"{e.FileName}  -  {e.VerdictText}");
        if (e.QuarantineId.Length > 0)
            sb.AppendLine(Loc.T(Quarantine.Contains(e.QuarantineId) ? "In quarantine: it can't run." : "No longer in quarantine."));
        if (e.QuarantineFailed) sb.AppendLine(Loc.T("It could NOT be moved to quarantine and is still in its folder."));
        if (e.InnerFile.Length > 0) sb.AppendLine(Loc.T("Inside the zip: {0}", e.InnerFile));
        if (e.Locked) sb.AppendLine(Loc.T("This zip is password-protected, so its contents can't be checked. Malware is often sent this way."));
        else if (e.ItemsSkipped > 0) sb.AppendLine(Loc.T("Not everything could be checked. Items skipped: {0}", e.ItemsSkipped));
        if (!e.HasTier && Explain(e) is { } explanation)
        {
            _detailsText.Text = sb.Append(explanation).ToString();
            return;
        }
        if (!e.HasTier)
        {
            sb.Append(Loc.T("Scanned before verdict tiers existed: only the engine counts were recorded (no community data)."));
            _detailsText.Text = sb.ToString();
            return;
        }
        sb.AppendLine(Loc.T("Why: {0}", VerdictClassifier.BuildReason(e.ResolvedTier, e.EngineHits.Select(h => h.EngineName).ToList(),
            e.Total, e.Reputation, e.VotesMalicious, e.YaraRuleNames.Count, e.Tags)));
        var none = Loc.T("none");
        sb.AppendLine(Loc.T("Engine hits: {0}", e.EngineHits.Count == 0 ? none : string.Join("; ", e.EngineHits.Select(h =>
            string.IsNullOrWhiteSpace(h.Result) ? h.EngineName : $"{h.EngineName} ({h.Result})"))));
        sb.AppendLine(Loc.T("Community: score {0}, votes {1} malicious / {2} harmless", e.Reputation, e.VotesMalicious, e.VotesHarmless));
        sb.Append(Loc.T("Tags: {0}", e.Tags.Count > 0 ? string.Join(", ", e.Tags) : none));
        sb.Append("   |   " + Loc.T("YARA: {0}", e.YaraRuleNames.Count > 0 ? string.Join(", ", e.YaraRuleNames) : none));
        _detailsText.Text = sb.ToString();
    }
}

/// <summary>Bordered scrollable surface for the selected-scan details.</summary>
internal class DetailsPanel : Panel, IThemed
{
    public DetailsPanel() { DoubleBuffered = true; AutoScroll = true; BackColor = Theme.Card; }

    [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int SetWindowTheme(IntPtr hwnd, string? appName, string? idList);

    public void ApplyTheme()
    {
        BackColor = Theme.Card;
        if (IsHandleCreated) SetWindowTheme(Handle, Theme.IsDark ? "DarkMode_Explorer" : null, null);
        Invalidate();
    }

    protected override void OnHandleCreated(EventArgs e) { base.OnHandleCreated(e); ApplyTheme(); }
    protected override void OnScroll(ScrollEventArgs se) { base.OnScroll(se); Invalidate(); }   // border is painted
    protected override void OnMouseWheel(MouseEventArgs e) { base.OnMouseWheel(e); Invalidate(); }
    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        using var pen = new Pen(Theme.Border);
        e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
    }
}
