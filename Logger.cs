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
                Directory.CreateDirectory(AppPaths.DataDir);
                var file = new FileInfo(AppConfig.LogPath);
                if (file.Exists && file.Length > 2_000_000) file.MoveTo(AppConfig.LogPath + ".old", overwrite: true);
                var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {message}{Environment.NewLine}";
                File.AppendAllText(AppConfig.LogPath, line);
            }
        }
        catch { /* best effort */ }
    }
}
