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
    private readonly LinkedList<(string Title, string Text, ToastKind Kind, Action? Click)> _pending = new();
    private bool _showing;
    private Action? _click;

    public ToastQueue(NotifyIcon icon)
    {
        _icon = icon;
        _next.Tick += (s, e) => { _next.Stop(); _showing = false; ShowNext(); };
        _icon.BalloonTipClosed += (s, e) => Advance();
        _icon.BalloonTipClicked += (s, e) => { var click = _click; Advance(); click?.Invoke(); };
    }

    private static int Priority(ToastKind kind) => kind switch
    {
        ToastKind.Malicious => 3, ToastKind.Suspicious => 2, ToastKind.NotScanned => 1, _ => 0
    };

    public void Show(string title, string text, ToastKind kind, Action? click = null)
    {
        // Most severe first; equal severity keeps arrival order.
        var next = _pending.First;
        while (next != null && Priority(next.Value.Kind) >= Priority(kind)) next = next.Next;
        if (next == null) _pending.AddLast((title, text, kind, click)); else _pending.AddBefore(next, (title, text, kind, click));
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
        var (title, text, kind, click) = node.Value;
        _click = click;
        if (!BalloonNative.TryShow(_icon, title, text, ToastIcons.Get(kind)))
            _icon.ShowBalloonTip(8000, title, text, Priority(kind) > 0 ? ToolTipIcon.Warning : ToolTipIcon.Info);
        _next.Interval = FallbackMs;
        _next.Start();
    }
}
