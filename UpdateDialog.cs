using System.Diagnostics;

namespace VTWatcherApp;

/// <summary>Offer, progress and errors of an update, in one window.</summary>
public static class UpdateDialog
{
    private static bool _open;

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int w, int h, uint flags);

    public static void Show(Update update)
    {
        if (_open) return;
        _open = true;
        try { TaskDialog.ShowDialog(Offer(update)); }
        finally { _open = false; }
    }

    public static void Message(string heading, string text, bool warning) => TaskDialog.ShowDialog(OnTop(new TaskDialogPage
    {
        Caption = "VT Watcher", Heading = heading, Text = text, AllowCancel = true, Buttons = { TaskDialogButton.OK },
        Icon = warning ? TaskDialogIcon.Warning : TaskDialogIcon.Information
    }));

    /// <summary>There is no window of ours in front, so Windows would open the dialog behind everything else.</summary>
    private static TaskDialogPage OnTop(TaskDialogPage page)
    {
        page.Created += (s, e) => SetWindowPos(page.BoundDialog!.Handle, -1, 0, 0, 0, 0, 0x0001 | 0x0002);
        return page;
    }

    private static TaskDialogPage Offer(Update update)
    {
        var go = new TaskDialogButton(Loc.T(update.CanInstall ? "Update now" : "Open the download page")) { AllowCloseDialog = !update.CanInstall };
        var news = new TaskDialogButton(Loc.T("What's new")) { AllowCloseDialog = false };
        var later = new TaskDialogButton(Loc.T("Later"));
        var page = new TaskDialogPage
        {
            Caption = "VT Watcher", Heading = Loc.T("VT Watcher {0} is available", update.Version),
            Text = Loc.T("You have version {0}. The app closes for a moment and starts again. Your settings and history are kept.", UpdateChecker.CurrentText),
            Icon = TaskDialogIcon.Information, AllowCancel = true, Buttons = { go, news, later }, DefaultButton = go
        };
        news.Click += (s, e) => OpenPage(update);
        go.Click += (s, e) => { if (update.CanInstall) page.Navigate(Progress(update)); else OpenPage(update); };
        return OnTop(page);
    }

    private static TaskDialogPage Progress(Update update)
    {
        var stop = new CancellationTokenSource();
        var bar = new TaskDialogProgressBar { Minimum = 0, Maximum = 100 };
        var page = new TaskDialogPage
        {
            Caption = "VT Watcher", Heading = Loc.T("Downloading version {0}...", update.Version), ProgressBar = bar,
            AllowCancel = true, Buttons = { TaskDialogButton.Cancel }
        };
        page.Destroyed += (s, e) => stop.Cancel();
        page.Created += async (s, e) =>
        {
            try
            {
                var setup = await UpdateChecker.DownloadAsync(update, new Progress<int>(p => { if (!stop.IsCancellationRequested) bar.Value = p; }), stop.Token);
                if (stop.IsCancellationRequested) return;
                Logger.Log($"Installing verified update {update.Version}");
                UpdateChecker.Install(setup);
                page.BoundDialog?.Close();
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            catch (Exception ex)
            {
                Logger.Log($"Update to {update.Version} failed: {ex.Message}");
                if (!stop.IsCancellationRequested) page.Navigate(Failed(update, ex.Message));
            }
        };
        return page;
    }

    private static TaskDialogPage Failed(Update update, string why)
    {
        var open = new TaskDialogButton(Loc.T("Open the download page"));
        open.Click += (s, e) => OpenPage(update);
        return new TaskDialogPage
        {
            Caption = "VT Watcher", Heading = Loc.T("The update was not installed"),
            Text = Loc.T("Nothing was changed. You can try again later.") + "\n\n" + why,
            Icon = TaskDialogIcon.Warning, AllowCancel = true, Buttons = { open, TaskDialogButton.Close }
        };
    }

    private static void OpenPage(Update update)
    {
        try { Process.Start(new ProcessStartInfo(update.Page) { UseShellExecute = true }); }
        catch (Exception ex) { Logger.Log($"Could not open the update page: {ex.Message}"); }
    }
}
