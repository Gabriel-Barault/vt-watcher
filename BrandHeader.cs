namespace VTWatcherApp;

/// <summary>
/// Window header: icon + brand title (+ optional subtitle) on the Card surface with a 1px bottom
/// border (Swiss-style, works in both themes). Layout containers only - no manual pixel positions.
/// </summary>
public class BrandHeader : TableLayoutPanel, IThemed
{
    public BrandHeader(Icon appIcon, string title, string? subtitle = null, int iconSize = 36)
    {
        Dock = DockStyle.Top;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        ColumnCount = 2;
        RowCount = 1;
        Padding = new Padding(20, 14, 20, 15);
        DoubleBuffered = true;
        ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        BackColor = Theme.Card;

        var logo = new PictureBox
        {
            Image = LoadLogo() ?? appIcon.ToBitmap(),
            SizeMode = PictureBoxSizeMode.Zoom,
            Size = new Size(iconSize, iconSize),
            Margin = new Padding(0, 0, 16, 0),
            Anchor = AnchorStyles.Left
        };
        Controls.Add(logo, 0, 0);

        var textStack = new TableLayoutPanel
        {
            ColumnCount = 1,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0)
        };
        var titleLabel = Theme.MakeLabel(title);
        titleLabel.Font = Theme.FontBrand;
        Loc.Bind(titleLabel, title);
        textStack.Controls.Add(titleLabel);

        if (!string.IsNullOrEmpty(subtitle))
        {
            var sub = Theme.MakeLabel(subtitle, TextRole.Muted);
            sub.Margin = new Padding(0, 2, 0, 0);
            Loc.Bind(sub, subtitle);
            textStack.Controls.Add(sub);
        }
        Controls.Add(textStack, 1, 0);
    }

    // Full-resolution brand mark (the tray HICON is only 32px and looks soft when scaled up).
    private static Image? LoadLogo()
    {
        try
        {
            var asm = System.Reflection.Assembly.GetExecutingAssembly();
            var name = asm.GetManifestResourceNames().First(n => n.EndsWith("vt_icon.png"));
            using var s = asm.GetManifestResourceStream(name)!;
            return new Bitmap(s);
        }
        catch { return null; }
    }

    public void ApplyTheme()
    {
        BackColor = Theme.Card;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        using var pen = new Pen(Theme.Border);
        e.Graphics.DrawLine(pen, 0, Height - 1, Width, Height - 1);
    }
}
