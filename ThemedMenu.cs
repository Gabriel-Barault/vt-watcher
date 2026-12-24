namespace VTWatcherApp;

/// <summary>Tray context menu look: Card surface, Border outline, Muted hover - from the current Theme.</summary>
public class ThemedMenuRenderer : ToolStripProfessionalRenderer
{
    public ThemedMenuRenderer() : base(new Colors()) { RoundedEdges = false; }

    public static void Apply(ContextMenuStrip menu)
    {
        menu.Renderer = new ThemedMenuRenderer();   // new instance: color table caches values
        menu.BackColor = Theme.Card;
        menu.ForeColor = Theme.Foreground;
        menu.Font = Theme.FontBody;
        foreach (ToolStripItem item in menu.Items)
        {
            item.ForeColor = Theme.Foreground;
            item.BackColor = Theme.Card;
        }
    }

    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
    {
        e.TextColor = Theme.Foreground;
        base.OnRenderItemText(e);
    }

    private sealed class Colors : ProfessionalColorTable
    {
        public Colors() { UseSystemColors = false; }
        public override Color ToolStripDropDownBackground => Theme.Card;
        public override Color ImageMarginGradientBegin => Theme.Card;
        public override Color ImageMarginGradientMiddle => Theme.Card;
        public override Color ImageMarginGradientEnd => Theme.Card;
        public override Color MenuBorder => Theme.Border;
        public override Color MenuItemBorder => Theme.Muted;
        public override Color MenuItemSelected => Theme.Muted;
        public override Color MenuItemSelectedGradientBegin => Theme.Muted;
        public override Color MenuItemSelectedGradientEnd => Theme.Muted;
        public override Color SeparatorDark => Theme.Border;
        public override Color SeparatorLight => Theme.Card;
    }
}
