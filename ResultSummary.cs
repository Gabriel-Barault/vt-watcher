namespace VTWatcherApp;

/// <summary>One fact about a scan, short enough for a column. Tip holds the detail.</summary>
public sealed record Fact(Sign Sign, string Caption, string Value, string Tip = "")
{
    /// <summary>The facts that decide a verdict, always the same five in the same place. Advice explains them.</summary>
    public static List<Fact> For(HistoryEntry e)
    {
        int hits = e.EngineHits.Count;
        bool danger = e.ResolvedTier == VerdictTier.Malicious;
        var engines = VerdictClassifier.MajorHits(e.EngineHits.Select(h => h.EngineName)).Concat(e.EngineHits.Select(h => h.EngineName)).Distinct().ToList();
        var rules = e.LocalRules.Concat(e.YaraRuleNames).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var facts = new List<Fact>
        {
            e.Total == 0 ? new(Sign.Careful, Loc.T("Antivirus"), Loc.T("No result"))
                : new(hits == 0 ? Sign.Good : danger ? Sign.Bad : Sign.Careful, Loc.T("Antivirus"), Loc.T("{0} of {1} flag it", hits, e.Total), string.Join(", ", engines.Take(12))),
            rules.Count > 0 ? new(danger ? Sign.Bad : Sign.Careful, Loc.T("Malware rules"), Loc.N(rules.Count, "{0} match", "{0} matches", rules.Count), string.Join(", ", rules.Take(6)))
                : new(Sign.Neutral, Loc.T("Malware rules"), Loc.T(e.LocalChecked ? "No match" : "Not checked"))
        };

        if (e.FirstSubmitted is { } first)
        {
            int days = (int)Math.Max(0, (e.Timestamp.ToUniversalTime() - first).TotalDays);
            var when = days == 0 ? Loc.T("Today") : days < 60 ? Loc.N(days, "{0} day ago", "{0} days ago", days) : first.ToLocalTime().ToString("yyyy-MM-dd");
            facts.Add(new(days < Advice.NewDays ? Sign.Careful : Sign.Neutral, Loc.T("First seen"), when,
                e.UniqueSources > 0 ? Loc.N(e.UniqueSources, "{0} source has sent it in.", "{0} different sources have sent it in.", e.UniqueSources) : ""));
        }
        else facts.Add(new(Sign.Neutral, Loc.T("First seen"), Loc.T("Unknown")));

        facts.Add(e.Signature switch
        {
            SignatureState.Valid when Advice.IsYoung(e) => new(Sign.Careful, Loc.T("Signed by"), e.Publisher, Loc.T("{0}, with a certificate less than a month old", e.Publisher)),
            SignatureState.Valid => new(Sign.Neutral, Loc.T("Signed by"), e.Publisher, e.Publisher),
            SignatureState.Invalid => new(Sign.Bad, Loc.T("Signed by"), Loc.T("Not valid")),
            SignatureState.None => new(Sign.Neutral, Loc.T("Signed by"), Loc.T("Nobody")),
            _ => new(Sign.Neutral, Loc.T("Signed by"), Loc.T("Unknown"))
        });
        facts.Add(e.VotesMalicious > 0 ? new(Sign.Careful, Loc.T("User reports"), Loc.N(e.VotesMalicious, "{0} says harmful", "{0} say harmful", e.VotesMalicious))
            : e.Reputation < 0 ? new(Sign.Careful, Loc.T("User reports"), Loc.T("Bad reputation"))
            : new(Sign.Neutral, Loc.T("User reports"), Loc.T("None")));
        return facts;
    }
}

/// <summary>
/// The selected scan at a glance, under the history: verdict in words, then the facts in fixed columns.
/// Drawn by hand so every line can shorten itself; sizes come from the fonts, which already follow the screen scaling.
/// </summary>
public class ResultSummary : Control, IThemed
{
    private HistoryEntry? _entry;
    private string _headline = "", _file = "", _text = "";
    private ToastKind _kind;
    private List<Fact> _facts = new();
    private readonly List<(Rectangle Area, string Tip)> _tips = new();
    private readonly ToolTip _toolTip = new();
    private string _shownTip = "";

    public ResultSummary()
    {
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        SetStyle(ControlStyles.Selectable, false);
        TabStop = false;
        AccessibleRole = AccessibleRole.StaticText;
    }

    private static int Unit => Theme.FontBody.Height;
    private static int PadX => Unit * 4 / 5;
    private static int PadY => Unit * 3 / 5;
    private static int Gap => Unit / 2;
    public static int NeededHeight => PadY * 2 + Theme.FontSection.Height + Unit + Gap * 2 + Theme.FontCaps.Height + Unit / 6 + Theme.FontLabel.Height;

    public void Show(HistoryEntry? e)
    {
        _entry = e;
        _facts = new();
        _headline = _file = _text = "";
        if (e == null) _text = Loc.T("Select a scan to see its result here.");
        else
        {
            var advice = Advice.For(e);
            (_kind, _headline) = (advice.Kind, advice.Headline);
            var parts = new List<string> { e.InnerFile.Length > 0 ? $"{e.FileName} > {e.InnerFile}" : e.FileName };
            if (e.QuarantineFailed) parts.Insert(0, Loc.T("It could NOT be moved to quarantine and is still in its folder."));
            else if (Quarantine.Contains(e.QuarantineId)) parts.Insert(0, Loc.T("In quarantine: it can't run."));
            if (e.HasTier && e.ItemsSkipped > 0) parts.Insert(0, Loc.T("Only partly checked"));
            _file = string.Join("   \u2022   ", parts);
            if (e.HasTier) _facts = Fact.For(e);
            else _text = string.Join(" ", YaraNames.Explain(e.LocalRules).Take(1).Append(e.Locked
                ? Loc.T("This zip is password-protected, so its contents can't be checked. Malware is often sent this way.")
                : Advice.Explain(e) ?? Loc.T("Only the number of detections was recorded for this older scan.")));
        }
        AccessibleName = string.Join(". ", new[] { _headline, _file, _text }.Where(s => s.Length > 0).Concat(_facts.Select(f => $"{f.Caption}: {f.Value}")));
        Invalidate();
    }

    public void ApplyTheme() { BackColor = Theme.Card; Invalidate(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(Theme.Card);
        using var border = new Pen(Theme.Border);
        g.DrawRectangle(border, 0, 0, Width - 1, Height - 1);
        _tips.Clear();
        const TextFormatFlags line = TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine;
        const TextFormatFlags block = TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl;
        void Draw(string text, Font font, Rectangle area, Color color, string tip = "", TextFormatFlags flags = line)
        {
            TextRenderer.DrawText(g, text, font, area, color, flags);
            bool cut = flags == line && TextRenderer.MeasureText(g, text, font, Size.Empty, line).Width > area.Width;
            if (tip.Length > 0 || cut) _tips.Add((area, tip.Length > 0 ? tip : text));
        }

        int x = PadX, y = PadY, width = Width - PadX * 2;
        if (_entry == null)
        {
            Draw(_text, Theme.FontBody, new Rectangle(x, y, width, Height - PadY * 2), Theme.MutedForeground, flags: block);
            return;
        }

        int headHeight = Theme.FontSection.Height + Unit, icon = headHeight * 9 / 10;
        using (var picture = ToastIcons.Draw(_kind, icon)) g.DrawImage(picture, x, y + (headHeight - icon) / 2, icon, icon);
        int textX = x + icon + PadX * 3 / 4, textWidth = width - (textX - x);
        Draw(_headline, Theme.FontSection, new Rectangle(textX, y, textWidth, Theme.FontSection.Height), Theme.Foreground);
        Draw(_file, Theme.FontBody, new Rectangle(textX, y + Theme.FontSection.Height, textWidth, Unit), Theme.MutedForeground);
        y += headHeight + Gap;
        g.DrawLine(border, x, y, x + width, y);
        y += Gap;

        if (_facts.Count == 0)
        {
            Draw(_text, Theme.FontBody, new Rectangle(x, y, width, Height - y - PadY / 2), Theme.Foreground, flags: block);
            return;
        }
        int column = width / _facts.Count, mark = Theme.FontLabel.Height * 4 / 5;
        for (int i = 0; i < _facts.Count; i++)
        {
            var f = _facts[i];
            int left = x + column * i, room = column - PadX / 2;
            Draw(f.Caption.ToUpperInvariant(), Theme.FontCaps, new Rectangle(left, y, room, Theme.FontCaps.Height), Theme.MutedForeground);
            int valueY = y + Theme.FontCaps.Height + Unit / 6;
            // Symbol as well as color, so color is never the only cue. Neutral facts get none and stay quiet.
            int indent = f.Sign == Sign.Neutral ? 0 : mark;
            if (indent > 0) Draw(Marks.Symbol(f.Sign), Theme.FontLabel, new Rectangle(left, valueY, mark, Theme.FontLabel.Height), Marks.Color(f.Sign));
            Draw(f.Value, Theme.FontLabel, new Rectangle(left + indent, valueY, room - indent, Theme.FontLabel.Height),
                f.Sign is Sign.Careful or Sign.Bad ? Marks.Color(f.Sign) : Theme.Foreground, f.Tip);
        }
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        var tip = _tips.FirstOrDefault(t => t.Area.Contains(e.Location)).Tip ?? "";
        if (tip == _shownTip) return;
        _shownTip = tip;
        _toolTip.SetToolTip(this, tip);
    }

    protected override void Dispose(bool disposing) { if (disposing) _toolTip.Dispose(); base.Dispose(disposing); }
}

public static class Marks
{
    public static string Symbol(Sign s) => s switch { Sign.Good => "\u2713", Sign.Careful => "!", Sign.Bad => "\u2715", _ => "\u2022" };
    public static Color Color(Sign s) => s switch { Sign.Good => Theme.Accent, Sign.Careful => Theme.Warning, Sign.Bad => Theme.Destructive, _ => Theme.MutedForeground };
}
