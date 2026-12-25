using System.Drawing.Drawing2D;

namespace VTWatcherApp;

/// <summary>On/off switch. Position and a tick show the state too, so it never depends on color alone.</summary>
public class ToggleSwitch : CheckBox, IThemed
{
    public ToggleSwitch()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
            | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        AutoSize = true;
        Font = Theme.FontBody;
        Cursor = Cursors.Hand;
    }

    public void ApplyTheme() => Invalidate();

    // Font-relative like the other custom controls; the extra 6px leaves room for the focus ring.
    public override Size GetPreferredSize(Size proposedSize) => new((int)(Font.Height * 2.5) + 6, (int)(Font.Height * 1.4) + 6);

    protected override void OnCheckedChanged(EventArgs e) { base.OnCheckedChanged(e); Invalidate(); }
    protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
    protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(Parent?.BackColor.A == 255 ? Parent.BackColor : Theme.Card);
        g.SmoothingMode = SmoothingMode.AntiAlias;

        var track = new RectangleF(3, 3, Width - 7, Height - 7);
        Color fill = Checked ? Theme.Primary : Theme.Muted;
        Color edge = Checked ? Theme.Primary : Theme.MutedForeground;   // 3:1 against the card in both themes
        using (var path = Pill(track))
        using (var brush = new SolidBrush(fill))
        using (var pen = new Pen(edge, 1.5f)) { g.FillPath(brush, path); g.DrawPath(pen, path); }

        float gap = track.Height * 0.16f, d = track.Height - gap * 2;
        var knob = new RectangleF(Checked ? track.Right - gap - d : track.X + gap, track.Y + gap, d, d);
        using (var brush = new SolidBrush(Checked ? Theme.OnPrimary : Theme.MutedForeground)) g.FillEllipse(brush, knob);
        if (Checked)
        {
            using var tick = new Pen(Theme.Primary, Math.Max(1.5f, d / 8f)) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
            g.DrawLines(tick, new[]
            {
                new PointF(knob.X + d * 0.28f, knob.Y + d * 0.52f), new PointF(knob.X + d * 0.44f, knob.Y + d * 0.67f),
                new PointF(knob.X + d * 0.72f, knob.Y + d * 0.35f)
            });
        }

        if (Focused && ShowFocusCues)
        {
            using var path = Pill(new RectangleF(0.75f, 0.75f, Width - 2.5f, Height - 2.5f));
            using var ring = new Pen(Theme.Ring, 1.5f);
            g.DrawPath(ring, path);
        }
    }

    private static GraphicsPath Pill(RectangleF r)
    {
        var path = new GraphicsPath();
        path.AddArc(r.X, r.Y, r.Height, r.Height, 90, 180);
        path.AddArc(r.Right - r.Height, r.Y, r.Height, r.Height, 270, 180);
        path.CloseFigure();
        return path;
    }
}
