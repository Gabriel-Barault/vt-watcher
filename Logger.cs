namespace VTWatcherApp;

public static class Logger
{
    private static readonly object Lock = new();

    public static void Log(string message)
    {
        try
        {
            lock (Lock)
            {
                var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {message}{Environment.NewLine}";
                File.AppendAllText(AppConfig.LogPath, line);
            }
        }
        catch { /* best effort */ }
    }
}
