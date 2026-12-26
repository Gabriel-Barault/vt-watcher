using System.Drawing.Drawing2D;

namespace VTWatcherApp;

public class HistoryForm : Form
{
    private readonly Icon _appIcon;
    private DoubleBufferedDataGridView _grid = null!;
    private List<HistoryEntry> _entries = new();
    private Label _totalNum = null!, _cleanNum = null!, _flaggedNum = null!, _uncheckedNum = null!;
    private RoundedButton _openLinkBtn = null!, _recheckBtn = null!, _quarantineBtn = null!;
    private readonly Action<HistoryEntry> _recheck, _open;
    private ResultSummary _details = null!;
    private TableLayoutPanel _content = null!;
    private FlowLayoutPanel _stats = null!, _buttons = null!;
    private bool _shown;

    public HistoryForm(Icon appIcon, Action<HistoryEntry> recheck, Action<HistoryEntry> open)
    {
        _open = open;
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
        var card = new Card(new Padding(20, 8, 20, 8)) { Margin = new Padding(0, 0, 16, 0) };
        var title = Theme.MakeLabel(caption, TextRole.Caps);
        Loc.Bind(title, caption);
        card.Controls.Add(title);
        number = Theme.MakeLabel("0", role);
        number.Font = Theme.FontStat;
        number.Margin = new Padding(0, 2, 0, 0);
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
        MinimumSize = new Size(700, 540);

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
        _grid.CellDoubleClick += (s, e) => { if (e.RowIndex >= 0) OpenSelected(); };
        _grid.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.Handled = true; OpenSelected(); } };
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

        // ---------- the selected scan at a glance ----------
        _details = new ResultSummary { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 16) };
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
        openLinkBtn.Click += (s, e) => OpenSelected();
        _openLinkBtn = openLinkBtn;
        _recheckBtn = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        _recheckBtn.Click += (s, e) => { if (Selected is { } entry) _recheck(entry); };
        _quarantineBtn = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        _quarantineBtn.Click += (s, e) => { if (Selected is { } entry) Quarantine.TryAdd(this, entry); };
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
        Loc.Bind(openLinkBtn, "Explain result");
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
    /// window (high DPI, small screen) that was 0px and the history looked empty. The summary has a fixed height;
    /// if fewer than 2.5 scans would fit (half a row shows that the list goes on), the stat cards make room.
    /// </summary>
    private void FitRows()
    {
        if (!_shown || WindowState == FormWindowState.Minimized) return;
        int details = ResultSummary.NeededHeight + _details.Margin.Vertical;
        var card = _grid.Parent!;
        int gridMin = _grid.ColumnHeadersHeight + _grid.RowTemplate.Height * 5 / 2
            + card.Padding.Vertical + card.Margin.Vertical;
        int statsHeight = _stats.PreferredSize.Height + _stats.Margin.Vertical;
        int room = _content.ClientSize.Height - _content.Padding.Vertical
            - _buttons.PreferredSize.Height - _buttons.Margin.Vertical;

        _content.SuspendLayout();
        _stats.Visible = room - statsHeight >= gridMin + details;
        _content.RowStyles[2].Height = details;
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

    private void OpenSelected() { if (Selected is { } entry) _open(entry); }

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

    private void UpdateDetails()
    {
        if (_details == null) return;
        bool exists = Selected is { FullPath.Length: > 0 } s && File.Exists(s.FullPath);
        _openLinkBtn.Enabled = Selected != null;
        _recheckBtn.Enabled = exists;
        _quarantineBtn.Enabled = exists && Quarantine.Offered(Selected!);
        _details.Show(Selected);
    }
}
