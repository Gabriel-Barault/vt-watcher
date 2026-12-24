namespace VTWatcherApp;

/// <summary>
/// Status pill: colored dot + text label (never color alone). Built from standard controls
/// (Label inside a FlowLayoutPanel) so it scales correctly with Font-based DPI autoscale.
/// </summary>
public class StatusBadge : FlowLayoutPanel, IThemed
{
    private readonly Label _dot;
    private readonly Label _text;
    private VerdictTier _tier = VerdictTier.Clean;

    public StatusBadge()
    {
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        WrapContents = false;
        FlowDirection = FlowDirection.LeftToRight;
        Padding = new Padding(10, 5, 14, 5);
        DoubleBuffered = true;

        _dot = new Label
        {
            Text = "\u25CF", AutoSize = true, Font = new Font(Theme.FontBody.FontFamily, 8F),
            Margin = new Padding(0, 1, 6, 0), Tag = "keep"
        };
        _text = new Label { AutoSize = true, Font = Theme.FontLabel, Margin = new Padding(0, 1, 0, 0), Tag = "keep" };
        Controls.Add(_dot);
        Controls.Add(_text);
        ApplyTheme();
    }

    /// <summary>Legacy bool API (Settings): true = Clean/green, false = Malicious/red.</summary>
    public void SetState(bool ok, string text) => SetTier(ok ? VerdictTier.Clean : VerdictTier.Malicious, text);

    public void SetTier(VerdictTier tier, string text)
    {
        _tier = tier;
        _text.Text = text;
        ApplyTheme();
    }

    public static Color TierColor(VerdictTier tier) => tier switch
    {
        VerdictTier.Clean => Theme.Accent,
        VerdictTier.LowConfidence => Theme.Caution,
        VerdictTier.Suspicious => Theme.Warning,
        VerdictTier.Malicious => Theme.Destructive,
        _ => Theme.MutedForeground
    };

    public void ApplyTheme()
    {
        var c = TierColor(_tier);
        BackColor = Theme.Tint(c, 0.14);
        _dot.ForeColor = c;
        _text.ForeColor = Theme.Foreground;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var c = TierColor(_tier);
        using var pen = new Pen(Theme.Blend(Theme.Card, c, 0.4));
        e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
    }
}
