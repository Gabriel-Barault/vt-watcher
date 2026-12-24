using System.Drawing.Drawing2D;

namespace VTWatcherApp;

public enum ToastKind { Info, Clean, LowConfidence, Suspicious, Malicious, NotScanned }

/// <summary>Severity icons for toasts. Shape and symbol differ per kind, so color is never the only cue.</summary>
public static class ToastIcons
{
    private static readonly Dictionary<ToastKind, Icon> Cache = new();

    /// <summary>Cached for the app's lifetime (a handful of icons), so the HICONs are never freed. UI thread only.</summary>
    public static Icon Get(ToastKind kind)
    {
        if (Cache.TryGetValue(kind, out var icon)) return icon;
        using var bmp = Draw(kind, SystemInformation.IconSize.Width);   // Windows requires exactly SM_CXICON
        return Cache[kind] = Icon.FromHandle(bmp.GetHicon());
    }

    public static Bitmap Draw(ToastKind kind, int size)
    {
        // Fixed colors rather than Theme.*: toasts follow the Windows theme, not the app's.
        Palette l = Palette.Light, d = Palette.Dark;
        var (fill, ink) = kind switch
        {
            ToastKind.Clean => (l.Accent, l.OnAccent),
            ToastKind.LowConfidence => (d.Caution, d.OnCaution),
            ToastKind.Suspicious => (l.Warning, l.OnWarning),
            ToastKind.Malicious => (l.Destructive, l.OnDestructive),
            ToastKind.NotScanned => (Color.FromArgb(100, 116, 139), Color.White),
            _ => (l.Secondary, l.OnSecondary)
        };

        var bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.ScaleTransform(size / 32f, size / 32f);   // everything below is on a 32x32 grid

        using var brush = new SolidBrush(fill);
        using var edge = new Pen(fill, 3f) { LineJoin = LineJoin.Round };   // rounds the polygon corners
        using var pen = new Pen(ink, 3.4f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        using var inkBrush = new SolidBrush(ink);

        PointF[]? shape = kind switch
        {
            ToastKind.Suspicious => new PointF[] { new(16, 3.5f), new(29.5f, 27.5f), new(2.5f, 27.5f) },
            ToastKind.Malicious => new PointF[] { new(10.6f, 3), new(21.4f, 3), new(29, 10.6f), new(29, 21.4f),
                new(21.4f, 29), new(10.6f, 29), new(3, 21.4f), new(3, 10.6f) },
            _ => null
        };
        if (shape == null) g.FillEllipse(brush, 1, 1, 30, 30);
        else { g.FillPolygon(brush, shape); g.DrawPolygon(edge, shape); }

        void Dot(float x, float y) => g.FillEllipse(inkBrush, x - 2.1f, y - 2.1f, 4.2f, 4.2f);
        switch (kind)
        {
            case ToastKind.Clean:
                g.DrawLines(pen, new PointF[] { new(9.5f, 16.5f), new(14, 21), new(22.5f, 11.5f) });
                break;
            case ToastKind.LowConfidence:   // question mark
                g.DrawBezier(pen, 11.5f, 12, 11.5f, 5.5f, 20.5f, 5.5f, 20.5f, 11.5f);
                g.DrawBezier(pen, 20.5f, 11.5f, 20.5f, 15, 16, 15, 16, 18.8f);
                Dot(16, 24.2f);
                break;
            case ToastKind.Suspicious:
                g.DrawLine(pen, 16, 11.5f, 16, 18.5f);
                Dot(16, 24);
                break;
            case ToastKind.Malicious:
                g.DrawLine(pen, 11, 11, 21, 21);
                g.DrawLine(pen, 21, 11, 11, 21);
                break;
            case ToastKind.NotScanned:
                g.DrawLine(pen, 10, 16, 22, 16);
                break;
            default:   // "i"
                Dot(16, 9.3f);
                g.DrawLine(pen, 16, 15, 16, 23);
                break;
        }
        return bmp;
    }
}
