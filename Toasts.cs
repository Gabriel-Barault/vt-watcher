using System.Security;
using Microsoft.Win32;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace VTWatcherApp;

/// <summary>
/// Notifications that stay in the notification center. Only for things the user has to see or act on;
/// everything else is a tray balloon, which leaves nothing behind.
/// Clicks open a vtwatcher: link, so they work even if the app was restarted since.
/// </summary>
public static class Toasts
{
    private const string AppId = "VTWatcher.App";
    private const string AppKey = @"Software\Classes\AppUserModelId\" + AppId;
    private const string LinkKey = @"Software\Classes\vtwatcher";
    public const string Scheme = "vtwatcher:";

    private static bool _ready;

    /// <summary>An installed app has a Start menu entry; one without needs this registration to send notifications.</summary>
    public static void Register()
    {
        try
        {
            var logo = AppPaths.File(Path.Combine("icons", "app.png"));
            Directory.CreateDirectory(Path.GetDirectoryName(logo)!);
            using (var s = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream(
                System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceNames().First(n => n.EndsWith("vt_icon.png")))!)
            using (var f = File.Create(logo)) s.CopyTo(f);

            using (var key = Registry.CurrentUser.CreateSubKey(AppKey))
            {
                key.SetValue("DisplayName", "VT Watcher");
                key.SetValue("IconUri", logo);
            }
            // Any program or web page can open such a link, so all it can do is show one of our windows.
            using (var key = Registry.CurrentUser.CreateSubKey(LinkKey))
            {
                key.SetValue("", "URL:VT Watcher");
                key.SetValue("URL Protocol", "");
                using var command = key.CreateSubKey(@"shell\open\command");
                command.SetValue("", $"\"{Application.ExecutablePath}\" --open \"%1\"");
            }
            _ready = true;
        }
        catch (Exception ex) { Logger.Log($"Notification setup: {ex.Message}"); }
    }

    /// <summary>Removes everything this app left in the notification center (uninstall).</summary>
    public static void Clear() { try { ToastNotificationManager.History.Clear(AppId); } catch { /* nothing to clear */ } }

    /// <summary>
    /// False if Windows did not take it, so the caller can fall back. open is a window name or a https link.
    /// A new notification with the same tag replaces the old one.
    /// </summary>
    public static bool Show(string title, string text, ToastKind kind, string open, string? tag, string? link)
    {
        if (!_ready) return false;
        try
        {
            static string X(string s) => SecurityElement.Escape(new string(s.Where(c => c >= ' ' || c == '\n').ToArray()));
            string launch = open.StartsWith("https://") ? open : Scheme + open;
            var button = string.IsNullOrEmpty(link) ? ""
                : $"<actions><action content=\"{X(Loc.T("VirusTotal report"))}\" activationType=\"protocol\" arguments=\"{X(link)}\"/></actions>";
            var doc = new XmlDocument();
            doc.LoadXml($"<toast activationType=\"protocol\" launch=\"{X(launch)}\"{(kind == ToastKind.Malicious ? " duration=\"long\"" : "")}>"
                + "<visual><binding template=\"ToastGeneric\">"
                + $"<text>{X(title)}</text><text>{X(text)}</text>"
                + $"<image placement=\"appLogoOverride\" src=\"{X(new Uri(IconFile(kind)).AbsoluteUri)}\"/>"
                + $"</binding></visual>{button}</toast>");
            var toast = new ToastNotification(doc);
            if (!string.IsNullOrEmpty(tag)) toast.Tag = tag;
            var notifier = ToastNotificationManager.CreateToastNotifier(AppId);
            notifier.Show(toast);
            return notifier.Setting == NotificationSetting.Enabled;
        }
        catch (Exception ex)
        {
            Logger.Log($"Notification failed: {ex.Message}");
            return false;
        }
    }

    /// <summary>Tags still in the notification center, or null if Windows can't say.</summary>
    public static HashSet<string>? Present()
    {
        try { return ToastNotificationManager.History.GetHistory(AppId).Select(t => t.Tag).ToHashSet(); }
        catch { return null; }
    }

    public static void Remove(string tag)
    {
        if (!_ready) return;
        try { ToastNotificationManager.History.Remove(tag, "", AppId); } catch { /* already gone */ }
    }

    private static string IconFile(ToastKind kind)
    {
        var path = AppPaths.File(Path.Combine("icons", kind + ".png"));
        if (!File.Exists(path))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            using var bmp = ToastIcons.Draw(kind, 192);
            bmp.Save(path, System.Drawing.Imaging.ImageFormat.Png);
        }
        return path;
    }
}
