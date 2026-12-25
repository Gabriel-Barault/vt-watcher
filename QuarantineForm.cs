namespace VTWatcherApp;

/// <summary>Files moved to quarantine, with Restore and Delete.</summary>
public class QuarantineForm : Form
{
    private readonly DoubleBufferedDataGridView _grid;
    private readonly RoundedButton _restore, _delete;
    private List<QuarantineItem> _items = new();

    public QuarantineForm(Icon icon)
    {
        SuspendLayout();   // see SettingsForm: autoscale must run after children are added
        Loc.Bind(this, "VT Watcher - Quarantine");
        Icon = icon;
        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterScreen;
        Font = Theme.FontBody;
        ClientSize = new Size(860, 460);
        MinimumSize = new Size(620, 360);
        Load += (s, e) =>
        {
            var area = Screen.FromControl(this).WorkingArea.Size;
            MinimumSize = new Size(Math.Min(MinimumSize.Width, area.Width), Math.Min(MinimumSize.Height, area.Height));
            Size = new Size(Math.Min(Width, area.Width), Math.Min(Height, area.Height));
            CenterToScreen();
        };

        var outer = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        outer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        outer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        outer.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        outer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(outer);
        outer.Controls.Add(new BrandHeader(icon, "Quarantine", "Files kept here can't run", iconSize: 32), 0, 0);

        var card = new Card(new Padding(1)) { Margin = new Padding(20, 20, 20, 16), AutoSize = false, RowCount = 1 };
        card.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        _grid = new DoubleBufferedDataGridView
        {
            Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false, AllowUserToResizeColumns = false, MultiSelect = false, RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize, Margin = new Padding(0)
        };
        _grid.RowTemplate.Height = (int)(Theme.FontBody.Height * 2.9);
        foreach (var (name, weight) in new[] { ("Date", 20), ("File", 35), ("From", 45) })
        {
            _grid.Columns.Add(name, "");
            _grid.Columns[name]!.FillWeight = weight;
            _grid.Columns[name]!.SortMode = DataGridViewColumnSortMode.NotSortable;
        }
        _grid.Columns["Date"]!.MinimumWidth = TextRenderer.MeasureText("2026-12-17 16:33", Theme.FontBody).Width + 40;
        _grid.CellFormatting += (s, e) =>
        {
            if (e.ColumnIndex != 1 || _items.Count == 0) e.CellStyle!.ForeColor = Theme.MutedForeground;
        };
        _grid.CellPainting += (s, e) =>
        {
            if (e.RowIndex < 0) return;
            e.Paint(e.ClipBounds, e.PaintParts & ~DataGridViewPaintParts.Border);
            using var pen = new Pen(Theme.Border);
            e.Graphics!.DrawLine(pen, e.CellBounds.Left, e.CellBounds.Bottom - 1, e.CellBounds.Right, e.CellBounds.Bottom - 1);
            e.Handled = true;
        };
        _grid.SelectionChanged += (s, e) => UpdateButtons();
        card.Controls.Add(_grid, 0, 0);
        outer.Controls.Add(card, 0, 1);

        var buttons = new FlowLayoutPanel
        {
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = false, Margin = new Padding(20, 0, 20, 20)
        };
        _restore = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        _delete = new RoundedButton { Kind = ButtonKind.DangerOutline, Margin = new Padding(0) };
        Loc.Bind(_restore, "Restore...");
        Loc.Bind(_delete, "Delete permanently...");
        _restore.Click += (s, e) => RestoreSelected();
        _delete.Click += (s, e) => DeleteSelected();
        buttons.Controls.Add(_restore);
        buttons.Controls.Add(_delete);
        outer.Controls.Add(buttons, 0, 2);
        ResumeLayout(false);
        PerformLayout();

        Reload();
        Theme.Bind(this);
        void Refresh() { if (IsHandleCreated && !IsDisposed) BeginInvoke(Reload); }   // Changed can come from a scan thread
        void Restyle() => _grid.ApplyTheme();
        Quarantine.Changed += Refresh;
        Loc.Changed += Reload;
        Theme.Changed += Restyle;
        FormClosed += (s, e) => { Quarantine.Changed -= Refresh; Loc.Changed -= Reload; Theme.Changed -= Restyle; };
    }

    private QuarantineItem? Selected =>
        _grid.SelectedRows.Count > 0 && _grid.SelectedRows[0].Index < _items.Count ? _items[_grid.SelectedRows[0].Index] : null;

    public void Reload()
    {
        if (IsDisposed) return;
        _grid.Columns["Date"]!.HeaderText = Loc.T("MOVED");
        _grid.Columns["File"]!.HeaderText = Loc.T("FILE");
        _grid.Columns["From"]!.HeaderText = Loc.T("CAME FROM");
        _items = Quarantine.Load();
        _grid.Rows.Clear();
        foreach (var i in _items)
        {
            int row = _grid.Rows.Add(i.Date.ToString("yyyy-MM-dd HH:mm"), Path.GetFileName(i.OriginalPath), Path.GetDirectoryName(i.OriginalPath) ?? "");
            _grid.Rows[row].Cells["From"].ToolTipText = i.OriginalPath;
        }
        if (_items.Count == 0) _grid.Rows.Add("", Loc.T("Nothing in quarantine"), "");
        UpdateButtons();
    }

    private void UpdateButtons() => _restore.Enabled = _delete.Enabled = Selected != null;

    private void RestoreSelected()
    {
        if (Selected is not { } item) return;
        var name = Path.GetFileName(item.OriginalPath);
        if (!Ask(Loc.T("Restore {0}?", name),
            Loc.T("It was flagged as dangerous. Restore it only if you are sure it is safe.\n\nIt goes back to:\n{0}", Path.GetDirectoryName(item.OriginalPath)!),
            Loc.T("Restore file"), Loc.T("Keep in quarantine"))) return;
        Try(() => Quarantine.Restore(item.Id), Loc.T("Could not restore {0}", name));
    }

    private void DeleteSelected()
    {
        if (Selected is not { } item) return;
        var name = Path.GetFileName(item.OriginalPath);
        if (!Ask(Loc.T("Delete {0} permanently?", name), Loc.T("This can't be undone."), Loc.T("Delete file"), Loc.T("Keep in quarantine"))) return;
        Try(() => Quarantine.Delete(item.Id), Loc.T("Could not delete {0}", name));
    }

    private void Try(Action action, string failure)
    {
        try { action(); }
        catch (Exception ex)
        {
            Logger.Log($"{failure}: {ex.Message}");
            MessageBox.Show(this, failure + "\n\n" + ex.Message, "VT Watcher", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        Reload();
    }

    /// <summary>Buttons that say what they do; the safe choice is the default.</summary>
    private bool Ask(string heading, string text, string yes, string no)
    {
        var go = new TaskDialogButton(yes);
        var stay = new TaskDialogButton(no);
        return TaskDialog.ShowDialog(this, new TaskDialogPage
        {
            Caption = "VT Watcher", Heading = heading, Text = text, Icon = TaskDialogIcon.Warning,
            Buttons = { go, stay }, DefaultButton = stay, AllowCancel = true
        }) == go;
    }
}
