using System.Drawing.Drawing2D;

namespace VTWatcherApp;

/// <summary>Bordered Card surface. A vertical stack by default (single auto-sizing column).</summary>
public class Card : TableLayoutPanel, IThemed
{
    public Card(Padding? padding = null)
    {
        ColumnCount = 1;
        ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Dock = DockStyle.Fill;
        Padding = padding ?? new Padding(20, 16, 20, 16);
        DoubleBuffered = true;
        BackColor = Theme.Card;
    }

    public void ApplyTheme() { BackColor = Theme.Card; Invalidate(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        using var pen = new Pen(Theme.Border);
        e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
    }
}

/// <summary>Vertically scrolling container with a themed native scrollbar.</summary>
public class ScrollPanel : Panel, IThemed
{
    public ScrollPanel() { DoubleBuffered = true; AutoScroll = true; }

    [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int SetWindowTheme(IntPtr hwnd, string? appName, string? idList);

    public void ApplyTheme()
    {
        if (IsHandleCreated) SetWindowTheme(Handle, Theme.IsDark ? "DarkMode_Explorer" : null, null);
        Invalidate();
    }

    protected override void OnHandleCreated(EventArgs e) { base.OnHandleCreated(e); ApplyTheme(); }
}

/// <summary>Text field with a 1px themed border that switches to the Ring color on focus.</summary>
public class FieldBox : TableLayoutPanel, IThemed
{
    public TextBox Box { get; } = new() { BorderStyle = BorderStyle.None, Margin = new Padding(0), Font = Theme.FontBody };
    private readonly TableLayoutPanel _inner;

    public FieldBox()
    {
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        ColumnCount = 1;
        ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        Padding = new Padding(1);
        Margin = new Padding(0);
        Anchor = AnchorStyles.Left | AnchorStyles.Right;

        _inner = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            Dock = DockStyle.Fill,
            Padding = new Padding(12, 9, 12, 9),
            Margin = new Padding(0)
        };
        _inner.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        Box.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        _inner.Controls.Add(Box);
        Controls.Add(_inner);

        Box.GotFocus += (s, e) => ApplyTheme();
        Box.LostFocus += (s, e) => ApplyTheme();
        ApplyTheme();
    }

    [System.Diagnostics.CodeAnalysis.AllowNull]
    public override string Text { get => Box.Text; set => Box.Text = value ?? ""; }

    public void ApplyTheme()
    {
        BackColor = Box.Focused ? Theme.Ring : Theme.Border;
        _inner.BackColor = Theme.Muted;
        Box.BackColor = Theme.Muted;
        Box.ForeColor = Theme.Foreground;
    }
}

/// <summary>Custom checkbox (the system one cannot be themed for dark mode). Size is font-relative.</summary>
public class ThemedCheckBox : CheckBox, IThemed
{
    public ThemedCheckBox()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
            | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        AutoSize = true;
        Font = Theme.FontBody;
        Cursor = Cursors.Hand;
    }

    public void ApplyTheme() => Invalidate();

    private int BoxSize => (int)(Font.Height * 1.1);
    private int Gap => (int)(Font.Height * 0.6);

    public override Size GetPreferredSize(Size proposedSize)
    {
        var t = TextRenderer.MeasureText(Text, Font, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding);
        return new Size(BoxSize + Gap + t.Width + 2, Math.Max(BoxSize, t.Height) + 4);
    }

    protected override void OnCheckedChanged(EventArgs e) { base.OnCheckedChanged(e); Invalidate(); }
    protected override void OnEnabledChanged(EventArgs e) { base.OnEnabledChanged(e); Invalidate(); }
    protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
    protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        Color surface = Theme.Card;
        for (Control? p = Parent; p != null; p = p.Parent)
            if (p.BackColor.A == 255) { surface = p.BackColor; break; }
        g.Clear(surface);
        g.SmoothingMode = SmoothingMode.AntiAlias;

        int s = BoxSize;
        var box = new Rectangle(1, (Height - s) / 2, s - 1, s - 1);
        using var path = new GraphicsPath();
        int r = Math.Max(2, s / 5), d = r * 2;
        path.AddArc(box.X, box.Y, d, d, 180, 90);
        path.AddArc(box.Right - d, box.Y, d, d, 270, 90);
        path.AddArc(box.Right - d, box.Bottom - d, d, d, 0, 90);
        path.AddArc(box.X, box.Bottom - d, d, d, 90, 90);
        path.CloseFigure();

        bool on = Checked;
        Color fill = on ? (Enabled ? Theme.Primary : Theme.Blend(Theme.Card, Theme.MutedForeground, 0.35)) : Theme.Muted;
        Color border = on ? fill : Theme.Blend(Theme.Border, Theme.Foreground, 0.3);
        using (var b = new SolidBrush(fill)) g.FillPath(b, path);
        using (var pen = new Pen(border, 1f)) g.DrawPath(pen, path);

        if (on)
        {
            using var tick = new Pen(Enabled ? Theme.OnPrimary : Theme.Card, Math.Max(1.6f, s / 8f))
            { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
            g.DrawLines(tick, new[]
            {
                new PointF(box.X + s * 0.24f, box.Y + s * 0.52f),
                new PointF(box.X + s * 0.43f, box.Y + s * 0.70f),
                new PointF(box.X + s * 0.76f, box.Y + s * 0.30f)
            });
        }

        if (Focused && ShowFocusCues)
        {
            var rr = box; rr.Inflate(2, 2);
            using var ring = new Pen(Theme.Ring, 1.5f);
            g.DrawRectangle(ring, rr);
        }

        var textRect = new Rectangle(s + Gap, 0, Width - s - Gap, Height);
        TextRenderer.DrawText(g, Text, Font, textRect, Enabled ? Theme.Foreground : Theme.MutedForeground,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
    }
}
