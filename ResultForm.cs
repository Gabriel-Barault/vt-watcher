using System.Diagnostics;

namespace VTWatcherApp;

/// <summary>One result in plain words: what it means, what to do, why, and the buttons to do it.</summary>
public class ResultForm : Form
{
    private readonly string _id;
    private HistoryEntry _entry;
    private readonly Action<HistoryEntry> _recheck;
    private readonly PictureBox _icon = new() { SizeMode = PictureBoxSizeMode.Zoom, Size = new Size(48, 48), Margin = new Padding(0, 0, 16, 0), Anchor = AnchorStyles.Left | AnchorStyles.Top };
    private readonly Label _headline = Wrapping(Theme.FontTitle), _file = Wrapping(Theme.FontBody, TextRole.Muted), _action = Wrapping(Theme.FontSection);
    private readonly TableLayoutPanel _reasons = Stack(2);
    private readonly RoundedButton _quarantine, _check, _report;
    private DateTime? _checking;

    public string EntryId => _id;

    public ResultForm(Icon icon, HistoryEntry entry, Action<HistoryEntry> recheck, Action openQuarantine)
    {
        _id = entry.Id; _entry = entry; _recheck = recheck;
        SuspendLayout();   // see SettingsForm: autoscale must run after children are added
        Loc.Bind(this, "VT Watcher - Result");
        Icon = icon;
        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterScreen;
        Font = Theme.FontBody;
        ClientSize = new Size(640, 520);
        MinimumSize = new Size(560, 360);
        KeyPreview = true;
        KeyDown += (s, e) => { if (e.KeyCode == Keys.Escape) Close(); };

        var outer = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        outer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        outer.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        outer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(outer);

        var scroll = new ScrollPanel { Dock = DockStyle.Fill, Margin = new Padding(0) };
        var body = Stack(1);
        body.Dock = DockStyle.Top;
        body.Padding = new Padding(20);
        scroll.Controls.Add(body);
        outer.Controls.Add(scroll, 0, 0);

        var top = Stack(2);
        top.Controls.Add(_icon, 0, 0);
        var words = Stack(1);
        words.Controls.Add(_headline);
        _file.Margin = new Padding(0, 4, 0, 0);
        words.Controls.Add(_file);
        top.Controls.Add(words, 1, 0);
        body.Controls.Add(top);

        body.Controls.Add(Section("What to do", _action));
        body.Controls.Add(Section("Why", _reasons));

        var buttons = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = false, Margin = new Padding(20, 12, 20, 16) };
        _quarantine = new RoundedButton { Kind = ButtonKind.Primary, Margin = new Padding(0, 0, 8, 0) };
        _check = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0, 0, 8, 0) };
        _report = new RoundedButton { Kind = ButtonKind.Outline, Margin = new Padding(0) };
        Loc.Bind(_report, "VirusTotal report");
        _quarantine.Click += (s, e) => { if (Quarantine.Contains(_entry.QuarantineId)) openQuarantine(); else if (Quarantine.TryAdd(this, _entry)) Reload(); };
        _check.Click += (s, e) => { _checking = _entry.Timestamp; _recheck(_entry); if (_id.Length == 0) Close(); else Fill(); };   // entries from 1.0 have no id to follow
        _report.Click += (s, e) => OpenReport(_entry);
        buttons.Controls.AddRange(new Control[] { _quarantine, _check, _report });
        outer.Controls.Add(buttons, 0, 1);
        ResumeLayout(false);
        PerformLayout();

        Load += (s, e) =>
        {
            // As tall as the text needs, within the screen.
            var area = Screen.FromControl(this).WorkingArea.Size;
            MinimumSize = new Size(Math.Min(MinimumSize.Width, area.Width), Math.Min(MinimumSize.Height, area.Height));
            PerformLayout();
            int wanted = Height - ClientSize.Height + body.Height + buttons.PreferredSize.Height + buttons.Margin.Vertical;
            Size = new Size(Math.Min(Width, area.Width), Math.Clamp(wanted, MinimumSize.Height, area.Height));
            CenterToScreen();
        };

        Fill();
        Theme.Bind(this);
        void OnStore() { if (IsHandleCreated && !IsDisposed) try { BeginInvoke(Reload); } catch (InvalidOperationException) { } }   // scan threads
        HistoryStore.Changed += OnStore;
        Quarantine.Changed += OnStore;
        Loc.Changed += Fill;
        Theme.Changed += Fill;
        FormClosed += (s, e) => { HistoryStore.Changed -= OnStore; Quarantine.Changed -= OnStore; Loc.Changed -= Fill; Theme.Changed -= Fill; };
    }

    public static void OpenReport(HistoryEntry e)
    {
        if (!e.Link.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return;
        try { Process.Start(new ProcessStartInfo(e.Link) { UseShellExecute = true }); }
        catch (Exception ex) { Logger.Log($"Could not open the report: {ex.Message}"); }
    }

    private void Reload()
    {
        if (IsDisposed || _id.Length == 0 || HistoryStore.Load().FirstOrDefault(x => x.Id == _id) is not { } now) return;
        _entry = now;
        if (_checking != now.Timestamp) _checking = null;   // a new answer is in
        Fill();
    }

    private void Fill()
    {
        if (IsDisposed) return;
        var advice = Advice.For(_entry);
        SuspendLayout();
        var old = _icon.Image;
        _icon.Image = ToastIcons.Draw(advice.Kind, 144);
        old?.Dispose();
        _headline.Text = advice.Headline;
        _file.Text = (_entry.InnerFile.Length > 0 ? $"{_entry.FileName} > {_entry.InnerFile}" : _entry.FileName) + "\n" + _entry.VerdictText + "  -  " + _entry.Timestamp.ToString("yyyy-MM-dd HH:mm");
        _action.Text = advice.Action;

        _reasons.SuspendLayout();
        while (_reasons.Controls.Count > 0) _reasons.Controls[0].Dispose();
        _reasons.RowStyles.Clear();
        var reasons = advice.Reasons.ToList();
        if (_entry.QuarantineFailed) reasons.Insert(0, (Sign.Bad, Loc.T("It could NOT be moved to quarantine and is still in its folder.")));
        if (_entry.HasTier && _entry.ItemsSkipped > 0) reasons.Add((Sign.Careful, Loc.T("Not everything could be checked. Items skipped: {0}", _entry.ItemsSkipped)));
        if (_entry.HasTier && _entry.FirstSubmitted == null) reasons.Add((Sign.Neutral, Loc.T("This scan was made by an older version. Use Check again for the full explanation.")));
        int row = 0;
        foreach (var (sign, text) in reasons)
        {
            // Symbol as well as color, so color is never the only cue.
            var mark = new Label
            {
                AutoSize = true, Font = Theme.FontLabel, Tag = "keep", Margin = new Padding(0, 0, 8, 8),
                Text = sign switch { Sign.Good => "\u2713", Sign.Careful => "!", Sign.Bad => "\u2715", _ => "\u2022" },
                ForeColor = sign switch { Sign.Good => Theme.Accent, Sign.Careful => Theme.Warning, Sign.Bad => Theme.Destructive, _ => Theme.MutedForeground },
                AccessibleName = sign switch { Sign.Good => Loc.T("Good sign"), Sign.Careful => Loc.T("Be careful"), Sign.Bad => Loc.T("Bad sign"), _ => Loc.T("Information") }
            };
            var line = Wrapping(Theme.FontBody);
            line.Text = text;
            line.Margin = new Padding(0, 0, 0, 8);
            _reasons.Controls.Add(mark, 0, row);
            _reasons.Controls.Add(line, 1, row++);
        }
        _reasons.ResumeLayout(true);
        _reasons.Parent!.Visible = reasons.Count > 0;

        bool exists = _entry.FullPath.Length > 0 && File.Exists(_entry.FullPath);
        bool stored = Quarantine.Contains(_entry.QuarantineId);
        _quarantine.Visible = stored || exists && Quarantine.Offered(_entry);
        _quarantine.Text = Loc.T(stored ? "Open quarantine" : "Move to quarantine");
        _quarantine.Kind = _entry.ResolvedTier == VerdictTier.Malicious ? ButtonKind.Primary : ButtonKind.Outline;
        _check.Enabled = exists && _checking == null;
        _check.Text = Loc.T(_checking != null ? "Checking..." : "Check again");
        _report.Enabled = _entry.Link.Length > 0;
        ResumeLayout(true);
    }

    private static TableLayoutPanel Stack(int columns)
    {
        var t = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = columns, Margin = new Padding(0), Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top };
        if (columns == 2) t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        return t;
    }

    private static Card Section(string title, Control content)
    {
        var card = new Card { Margin = new Padding(0, 16, 0, 0), Dock = DockStyle.None, Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top };
        var label = Theme.MakeLabel(title, TextRole.Caps);
        label.Margin = new Padding(0, 0, 0, 8);
        Loc.Bind(label, title);
        card.Controls.Add(label);
        card.Controls.Add(content);
        return card;
    }

    /// <summary>Anchored on both sides in a percent column, so it wraps at whatever width the window has.</summary>
    private static Label Wrapping(Font font, string? role = null) => new()
    {
        AutoSize = true, Font = font, Tag = role, Margin = new Padding(0), UseMnemonic = false, Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top
    };
}
