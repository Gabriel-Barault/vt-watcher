using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace VTWatcherApp;

public enum ThemeMode { System, Light, Dark }

/// <summary>Anything custom that needs to repaint/restyle itself when the theme flips.</summary>
public interface IThemed
{
    void ApplyTheme();
}

/// <summary>Text roles stored in Control.Tag (as a string) so the tree walker knows how to color a Label.</summary>
public static class TextRole
{
    public const string Muted = "muted";
    public const string Title = "title";
    public const string Section = "section";
    public const string Caps = "caps";
    public const string Accent = "accent";
    public const string Danger = "danger";
}

/// <summary>One complete set of semantic colors (values come straight from DESIGN_SPEC.md).</summary>
public sealed class Palette
{
    public Color Primary, OnPrimary, Secondary, OnSecondary, Accent, OnAccent,
        Background, Foreground, Card, CardForeground, Muted, MutedForeground,
        Border, Destructive, OnDestructive, Caution, OnCaution, Warning, OnWarning, Ring;

    private static Color H(string hex) => ColorTranslator.FromHtml(hex);

    public static readonly Palette Light = new()
    {
        Primary = H("#1E3A5F"), OnPrimary = H("#FFFFFF"),
        Secondary = H("#2563EB"), OnSecondary = H("#FFFFFF"),
        Accent = H("#059669"), OnAccent = H("#FFFFFF"),
        Background = H("#F8FAFC"), Foreground = H("#0F172A"),
        Card = H("#FFFFFF"), CardForeground = H("#0F172A"),
        Muted = H("#F1F3F5"), MutedForeground = H("#475569"),
        Border = H("#E4E7EB"),
        Destructive = H("#DC2626"), OnDestructive = H("#FFFFFF"),
        Caution = H("#D97706"), OnCaution = H("#FFFFFF"),
        Warning = H("#EA580C"), OnWarning = H("#FFFFFF"),
        Ring = H("#1E3A5F")
    };

    public static readonly Palette Dark = new()
    {
        Primary = H("#3B82F6"), OnPrimary = H("#0B1220"),
        Secondary = H("#1E293B"), OnSecondary = H("#F8FAFC"),
        Accent = H("#22C55E"), OnAccent = H("#0B1220"),
        Background = H("#0A0A0A"), Foreground = H("#E5E7EB"),
        Card = H("#121212"), CardForeground = H("#E5E7EB"),
        Muted = H("#181818"), MutedForeground = H("#94A3B8"),
        Border = H("#232323"),
        Destructive = H("#EF4444"), OnDestructive = H("#0B1220"),
        Caution = H("#FBBF24"), OnCaution = H("#1F1300"),
        Warning = H("#FB923C"), OnWarning = H("#2A1200"),
        Ring = H("#3B82F6")
    };
}

/// <summary>
/// Two-theme system (Light = Minimalism/Swiss + security blue, Dark = OLED). All colors are
/// resolved at paint/apply time from <see cref="Current"/>, so flipping the mode and raising
/// <see cref="Changed"/> restyles every open window live.
/// </summary>
public static class Theme
{
    // ---------- typography (declared first: static initializers run in textual order) ----------
    // Inter is embedded (Fonts\*.ttf) and registered process-privately; if that ever fails the
    // fonts silently fall back to Segoe UI so the app never looks broken.
    private static readonly bool _interLoaded = LoadEmbeddedInter();
    private static readonly string _reg = Pick("Inter", "Segoe UI");
    private static readonly string _med = Pick("Inter Medium", "Segoe UI Semibold");
    private static readonly string _semi = Pick("Inter SemiBold", "Segoe UI Semibold");

    public static string FontFamilyInUse => _reg;

    public static readonly Font FontBody = new(_reg, 9.5F);                          // Inter 400
    public static readonly Font FontLabel = new(_med, 9F);                           // Inter 500
    public static readonly Font FontCaps = new(_med, 7.5F);                          // Inter 500, uppercase
    public static readonly Font FontSection = new(_semi, 10.5F);                     // Inter 600 (H2)
    public static readonly Font FontTitle = new(_semi, 13F);                         // Inter 600 (H1)
    public static readonly Font FontBrand = new(_reg, 14F, FontStyle.Bold);          // Inter 700
    public static readonly Font FontStat = new(_reg, 18F, FontStyle.Bold);           // big numbers
    public static readonly Font FontSmall = new(_reg, 8.5F);

    // ---------- mode / palette ----------
    public static ThemeMode Mode { get; private set; } = ThemeMode.System;
    public static Palette Current { get; private set; } = Palette.Light;
    public static bool IsDark => ReferenceEquals(Current, Palette.Dark);
    public static event Action? Changed;

    private static bool _hooked;
    private static Control? _marshal;
    private static bool _resolvedOnce;

    public static void SetMode(ThemeMode mode)
    {
        Mode = mode;
        if (!_hooked)
        {
            _hooked = true;
            _marshal = new Control();
            _ = _marshal.Handle;   // create on the UI thread so OS-theme events can be marshaled back

            // Follow the OS live while in System mode.
            SystemEvents.UserPreferenceChanged += (s, e) =>
            {
                if (Mode != ThemeMode.System || e.Category != UserPreferenceCategory.General) return;
                try { _marshal!.BeginInvoke(Resolve); } catch { /* shutting down */ }
            };
        }
        Resolve();
    }

    private static void Resolve()
    {
        var wanted = Mode switch
        {
            ThemeMode.Light => Palette.Light,
            ThemeMode.Dark => Palette.Dark,
            _ => SystemUsesLightTheme() ? Palette.Light : Palette.Dark
        };
        if (ReferenceEquals(wanted, Current) && _resolvedOnce) return;
        _resolvedOnce = true;
        Current = wanted;
        Changed?.Invoke();
    }

    public static bool SystemUsesLightTheme()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue("AppsUseLightTheme") is not int v || v != 0;
        }
        catch { return true; }
    }

    // ---------- semantic colors ----------
    public static Color Primary => Current.Primary;
    public static Color OnPrimary => Current.OnPrimary;
    public static Color Secondary => Current.Secondary;
    public static Color OnSecondary => Current.OnSecondary;
    public static Color Accent => Current.Accent;
    public static Color OnAccent => Current.OnAccent;
    public static Color Background => Current.Background;
    public static Color Foreground => Current.Foreground;
    public static Color Card => Current.Card;
    public static Color CardForeground => Current.CardForeground;
    public static Color Muted => Current.Muted;
    public static Color MutedForeground => Current.MutedForeground;
    public static Color Border => Current.Border;
    public static Color Destructive => Current.Destructive;
    public static Color OnDestructive => Current.OnDestructive;
    public static Color Caution => Current.Caution;
    public static Color OnCaution => Current.OnCaution;
    public static Color Warning => Current.Warning;
    public static Color OnWarning => Current.OnWarning;
    public static Color Ring => Current.Ring;

    /// <summary>Hyperlink color: brand blue that stays readable on each background.</summary>
    public static Color Link => IsDark ? Current.Primary : Current.Secondary;

    /// <summary>Opaque blend (DataGridView/GDI cannot use alpha colors).</summary>
    public static Color Blend(Color from, Color to, double t) => Color.FromArgb(
        255,
        (int)Math.Round(from.R + (to.R - from.R) * t),
        (int)Math.Round(from.G + (to.G - from.G) * t),
        (int)Math.Round(from.B + (to.B - from.B) * t));

    public static Color Hover(Color c) => IsDark ? Blend(c, Color.White, 0.14) : Blend(c, Color.Black, 0.18);
    /// <summary>Soft opaque tint of a color over the card surface (badges, selected rows).</summary>
    public static Color Tint(Color c, double amount = 0.14) => Blend(Card, c, amount);

    private static string Pick(string wanted, string fallback)
    {
        if (!_interLoaded) return fallback;
        using var f = new Font(wanted, 10F);
        return string.Equals(f.Name, wanted, StringComparison.OrdinalIgnoreCase) ? wanted : fallback;
    }

    [DllImport("gdi32.dll")]
    private static extern IntPtr AddFontMemResourceEx(IntPtr pbFont, uint cbFont, IntPtr pdv, out uint pcFonts);

    private static bool LoadEmbeddedInter()
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            int ok = 0;
            foreach (var name in asm.GetManifestResourceNames().Where(n => n.EndsWith(".ttf")))
            {
                using var s = asm.GetManifestResourceStream(name)!;
                var bytes = new byte[s.Length];
                s.ReadExactly(bytes);
                var ptr = Marshal.AllocHGlobal(bytes.Length);
                try
                {
                    Marshal.Copy(bytes, 0, ptr, bytes.Length);
                    if (AddFontMemResourceEx(ptr, (uint)bytes.Length, IntPtr.Zero, out _) != IntPtr.Zero) ok++;
                }
                finally { Marshal.FreeHGlobal(ptr); }
            }
            return ok > 0;
        }
        catch { return false; }
    }

    // ---------- window chrome ----------
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    public static void ApplyTitleBar(Form f)
    {
        if (!f.IsHandleCreated) return;
        try
        {
            int dark = IsDark ? 1 : 0;
            // 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (19 on older Win10 builds)
            if (DwmSetWindowAttribute(f.Handle, 20, ref dark, sizeof(int)) != 0)
                DwmSetWindowAttribute(f.Handle, 19, ref dark, sizeof(int));
        }
        catch { /* cosmetic only */ }
    }

    /// <summary>Apply the theme to a form now, whenever the theme changes, and once its handle exists.</summary>
    public static void Bind(Form f)
    {
        void OnChanged() { if (!f.IsDisposed) ApplyTree(f); }
        Changed += OnChanged;
        f.FormClosed += (s, e) => Changed -= OnChanged;
        f.HandleCreated += (s, e) => ApplyTitleBar(f);
        ApplyTree(f);
    }

    // ---------- tree walker ----------
    /// <summary>Restyle a form and everything inside it from the current palette.</summary>
    public static void ApplyTree(Control root)
    {
        root.SuspendLayout();
        try
        {
            if (root is Form form)
            {
                form.BackColor = Background;
                form.ForeColor = Foreground;
                ApplyTitleBar(form);
            }
            Walk(root);
        }
        finally { root.ResumeLayout(true); }
        root.Invalidate(true);
    }

    private static void Walk(Control parent)
    {
        foreach (Control c in parent.Controls)
        {
            if (c is IThemed t) t.ApplyTheme();
            else if (c is LinkLabel ll)
            {
                StyleLabel(ll);
                ll.LinkColor = ll.VisitedLinkColor = Link;
                ll.ActiveLinkColor = Hover(Link);
            }
            else if (c is Label l) StyleLabel(l);
            Walk(c);
        }
    }

    private static void StyleLabel(Label l)
    {
        if (l.Tag as string == "keep") return;   // owner (e.g. StatusBadge) colors it itself
        l.ForeColor = (l.Tag as string) switch
        {
            TextRole.Muted or TextRole.Caps => MutedForeground,
            TextRole.Accent => Accent,
            TextRole.Danger => Destructive,
            _ => Foreground
        };
    }

    public static Label MakeLabel(string text, string? role = null)
    {
        var l = new Label { Text = text, AutoSize = true, Tag = role, Margin = new Padding(0) };
        switch (role)
        {
            case TextRole.Title: l.Font = FontTitle; break;
            case TextRole.Section: l.Font = FontSection; break;
            case TextRole.Caps: l.Font = FontCaps; l.Text = text.ToUpperInvariant(); break;
            case TextRole.Muted: l.Font = FontBody; break;
            default: l.Font = FontLabel; break;
        }
        StyleLabel(l);
        return l;
    }
}
