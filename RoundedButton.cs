using System.Drawing.Drawing2D;

namespace VTWatcherApp;

public enum ButtonKind { Primary, Outline, DangerOutline }

/// <summary>
/// Flat, rounded button drawn with GDI+. Colors are resolved from Theme at paint time (no hardcoded
/// colors), the opaque corner color is taken from the parent's BackColor (never Transparent - that
/// ghosts on repaint), and the size comes from GetPreferredSize (font-relative, DPI-safe).
/// </summary>
public class RoundedButton : Button, IThemed
{
    public ButtonKind Kind { get; set; } = ButtonKind.Primary;
    /// <summary>For segmented selectors: a selected Outline button renders as Primary.</summary>
    public bool Selected { get => _selected; set { _selected = value; Invalidate(); } }
    public int CornerRadius { get; set; } = 6;

    private bool _selected;
    private bool _hovered;

    public RoundedButton()
    {
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint
            | ControlStyles.ResizeRedraw | ControlStyles.OptimizedDoubleBuffer, true);
        DoubleBuffered = true;
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        Font = Theme.FontLabel;
        Cursor = Cursors.Hand;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        UseVisualStyleBackColor = false;
        MouseEnter += (s, e) => { _hovered = true; Invalidate(); };
        MouseLeave += (s, e) => { _hovered = false; Invalidate(); };
    }

    public void ApplyTheme() => Invalidate();

    public override Size GetPreferredSize(Size proposedSize)
    {
        var text = TextRenderer.MeasureText(Text, Font, new Size(int.MaxValue, int.MaxValue),
            TextFormatFlags.NoPadding);
        int h = Font.Height;
        return new Size(text.Width + (int)(h * 2.4), (int)(h * 2.3));
    }

    private Color SurfaceColor()
    {
        for (Control? p = Parent; p != null; p = p.Parent)
            if (p.BackColor.A == 255) return p.BackColor;
        return Theme.Background;
    }

    protected override void OnPaint(PaintEventArgs pevent)
    {
        var g = pevent.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(SurfaceColor());

        var rect = new Rectangle(0, 0, Width - 1, Height - 1);
        int radius = Math.Max(2, CornerRadius * DeviceDpi / 96);
        using var path = RoundedRect(rect, radius);

        var kind = (_selected && Kind == ButtonKind.Outline) ? ButtonKind.Primary : Kind;
        Color fill, border, text;
        switch (kind)
        {
            case ButtonKind.Primary:
                fill = _hovered ? Theme.Hover(Theme.Primary) : Theme.Primary;
                border = fill; text = Theme.OnPrimary; break;
            case ButtonKind.DangerOutline:
                fill = _hovered ? Theme.Tint(Theme.Destructive, 0.12) : Theme.Card;
                border = Theme.Destructive; text = Theme.Destructive; break;
            default:
                fill = _hovered ? Theme.Muted : Theme.Card;
                border = _hovered ? Theme.MutedForeground : Theme.Blend(Theme.Border, Theme.Foreground, 0.12);
                text = Theme.Foreground; break;
        }

        if (!Enabled)
        {
            fill = Theme.Card;
            border = Theme.Border;
            text = Theme.Blend(Theme.Card, Theme.MutedForeground, 0.6);
        }

        using (var bg = new SolidBrush(fill)) g.FillPath(bg, path);
        using (var pen = new Pen(border, 1f)) g.DrawPath(pen, path);

        if (Focused && ShowFocusCues)
        {
            var ringRect = rect; ringRect.Inflate(-3, -3);
            using var ringPath = RoundedRect(ringRect, Math.Max(2, radius - 2));
            using var ring = new Pen(kind == ButtonKind.Primary ? Theme.OnPrimary : Theme.Ring, 1.5f);
            g.DrawPath(ring, ringPath);
        }

        TextRenderer.DrawText(g, Text, Font, rect, text,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
    }

    protected override void OnEnabledChanged(EventArgs e) { base.OnEnabledChanged(e); Invalidate(); }
    protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
    protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }

    private static GraphicsPath RoundedRect(Rectangle bounds, int radius)
    {
        int d = radius * 2;
        var path = new GraphicsPath();
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
}
