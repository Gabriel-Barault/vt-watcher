namespace VTWatcherApp;

/// <summary>
/// DataGridView with DoubleBuffered forced on (protected + off by default; without it resizing
/// ghosts/smears the rows) and all colors pulled from the Theme.
/// IMPORTANT: DataGridView paints with GDI, so every color assigned here must be fully OPAQUE -
/// no alpha (an alpha selection color rendered rows black). Theme.Blend/Tint produce opaque colors.
/// </summary>
public class DoubleBufferedDataGridView : DataGridView, IThemed
{
    public DoubleBufferedDataGridView()
    {
        DoubleBuffered = true;
        ApplyTheme();
    }

    [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int SetWindowTheme(IntPtr hwnd, string? appName, string? idList);

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        ApplyTheme();   // re-assert once the native handle exists (border/grid settings can be reset at creation)
    }

    // Native scrollbars stay bright white unless the control is switched to the dark Explorer theme.
    private void ApplyScrollbarTheme()
    {
        if (!IsHandleCreated) return;
        if (!Theme.IsDark && !_scrollbarThemed) return;   // leave the stock look alone in light mode
        try
        {
            string? cls = Theme.IsDark ? "DarkMode_Explorer" : null;   // null = restore default visual style
            SetWindowTheme(Handle, cls, null);
            // The grid's scrollbars are child controls with their own handles.
            foreach (Control c in Controls)
                if (c is ScrollBar && c.IsHandleCreated) SetWindowTheme(c.Handle, cls, null);
            _scrollbarThemed = Theme.IsDark;
        }
        catch { /* cosmetic */ }
    }

    private bool _scrollbarThemed;

    public Color SelectionFill => Theme.Tint(Theme.Primary, Theme.IsDark ? 0.24 : 0.10);

    public void ApplyTheme()
    {
        BackgroundColor = Theme.Card;
        GridColor = Theme.Border;
        BorderStyle = BorderStyle.None;
        // No stock cell borders: they rendered as heavy 3D-gray lines in light mode. The owner
        // (HistoryForm.CellPainting) draws a 1px Theme.Border divider under each row instead.
        CellBorderStyle = DataGridViewCellBorderStyle.None;
        EnableHeadersVisualStyles = false;
        ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;

        var h = ColumnHeadersDefaultCellStyle;
        h.BackColor = Theme.Muted;
        h.ForeColor = Theme.MutedForeground;
        h.SelectionBackColor = Theme.Muted;
        h.SelectionForeColor = Theme.MutedForeground;
        h.Font = Theme.FontCaps;
        h.Alignment = DataGridViewContentAlignment.MiddleLeft;
        h.Padding = new Padding(12, 8, 8, 8);

        var d = DefaultCellStyle;
        d.BackColor = Theme.Card;
        d.ForeColor = Theme.Foreground;
        d.Font = Theme.FontBody;
        d.SelectionBackColor = SelectionFill;
        d.SelectionForeColor = Theme.Foreground;
        d.Padding = new Padding(8, 0, 8, 0);

        AlternatingRowsDefaultCellStyle.BackColor = Theme.Card;
        AlternatingRowsDefaultCellStyle.SelectionBackColor = SelectionFill;
        AlternatingRowsDefaultCellStyle.SelectionForeColor = Theme.Foreground;
        ApplyScrollbarTheme();
        Invalidate();
    }
}
