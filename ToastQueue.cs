namespace VTWatcherApp;

/// <summary>
/// Shows toasts one at a time from the single permanent tray icon. Windows silently drops a second
/// balloon from the same icon while one is on screen, so the next waits until the current one closes.
/// UI thread only.
/// </summary>
public sealed class ToastQueue
{
    private const int GapMs = 500;            // let Windows finish retiring the previous balloon
    private const int FallbackMs = 30000;     // if no close event ever arrives (e.g. notifications are off)

    private readonly NotifyIcon _icon;
    private readonly System.Windows.Forms.Timer _next = new();
    private readonly LinkedList<(string Title, string Text, ToolTipIcon Icon)> _pending = new();
    private bool _showing;

    public ToastQueue(NotifyIcon icon)
    {
        _icon = icon;
        _next.Tick += (s, e) => { _next.Stop(); _showing = false; ShowNext(); };
        _icon.BalloonTipClosed += (s, e) => Advance();
        _icon.BalloonTipClicked += (s, e) => Advance();
    }

    public void Show(string title, string text, ToolTipIcon icon)
    {
        var toast = (title, text, icon);
        if (icon != ToolTipIcon.Warning) _pending.AddLast(toast);
        else
        {
            // Warnings jump ahead of info toasts but keep their own order.
            var firstInfo = _pending.First;
            while (firstInfo != null && firstInfo.Value.Icon == ToolTipIcon.Warning) firstInfo = firstInfo.Next;
            if (firstInfo == null) _pending.AddLast(toast); else _pending.AddBefore(firstInfo, toast);
        }
        ShowNext();
    }

    private void Advance()
    {
        if (!_showing) return;
        _next.Stop();
        _next.Interval = GapMs;
        _next.Start();
    }

    private void ShowNext()
    {
        if (_showing || _pending.First is not { } node) return;
        _pending.RemoveFirst();
        _showing = true;
        _icon.ShowBalloonTip(8000, node.Value.Title, node.Value.Text, node.Value.Icon);
        _next.Interval = FallbackMs;
        _next.Start();
    }
}
