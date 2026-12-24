using System.Security.Cryptography;

namespace VTWatcherApp;

public class FileWatcherService : IDisposable
{
    private FileSystemWatcher? _fsw;
    private AppConfig _config;

    public event Action<string, ScanResult>? ScanCompleted;
    public event Action<string>? ScanSkippedNoKey;
    public event Action<string>? ScanTooLarge;
    public event Action<string>? ScanPending;

    public FileWatcherService(AppConfig config)
    {
        _config = config;
    }

    public void UpdateConfig(AppConfig config)
    {
        _config = config;
        Start();
    }

    public void Start()
    {
        Stop();

        if (!Directory.Exists(_config.WatchFolder))
        {
            Logger.Log($"Watch folder does not exist: {_config.WatchFolder}");
            return;
        }

        _fsw = new FileSystemWatcher(_config.WatchFolder)
        {
            IncludeSubdirectories = _config.IncludeSubfolders,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite,
            Filter = "*.*",
            EnableRaisingEvents = true
        };
        _fsw.Created += OnCreated;
        Logger.Log($"Watcher started on {_config.WatchFolder} (subfolders={_config.IncludeSubfolders}, extensions={string.Join(",", _config.Extensions)})");
    }

    public void Stop()
    {
        if (_fsw != null)
        {
            _fsw.EnableRaisingEvents = false;
            _fsw.Created -= OnCreated;
            _fsw.Dispose();
            _fsw = null;
        }
    }

    private async void OnCreated(object sender, FileSystemEventArgs e)
    {
        var ext = Path.GetExtension(e.FullPath).ToLowerInvariant();
        if (!_config.Extensions.Contains(ext)) return;

        await Task.Delay(3000);
        await ProcessFileAsync(e.FullPath);
    }

    private async Task ProcessFileAsync(string path)
    {
        try
        {
            if (!WaitUntilReadable(path, TimeSpan.FromSeconds(120)))
            {
                Logger.Log($"Timed out waiting for file to be ready: {path}");
                return;
            }

            var fileName = Path.GetFileName(path);
            Logger.Log($"Detected new file: {path}");

            var apiKey = _config.GetApiKeyPlain();
            if (string.IsNullOrWhiteSpace(apiKey))
            {
                Logger.Log($"No API key configured, skipping {fileName}");
                ScanSkippedNoKey?.Invoke(fileName);
                return;
            }

            string hash;
            using (var sha256 = SHA256.Create())
            await using (var stream = File.OpenRead(path))
            {
                var hashBytes = await sha256.ComputeHashAsync(stream);
                hash = Convert.ToHexString(hashBytes).ToLowerInvariant();
            }
            Logger.Log($"SHA256 for {fileName}: {hash}");

            var client = new VtClient(apiKey);
            var result = await client.ScanFileAsync(path, hash);

            if (result.TooLarge)
            {
                Logger.Log($"{fileName} exceeds 32MB upload limit");
                ScanTooLarge?.Invoke(fileName);
                return;
            }
            if (result.Pending)
            {
                Logger.Log($"{fileName} analysis still pending after timeout");
                ScanPending?.Invoke(fileName);
                return;
            }
            if (result.Error != null)
            {
                Logger.Log($"Error scanning {fileName}: {result.Error}");
                return;
            }

            Logger.Log($"{fileName} -> malicious={result.Malicious} suspicious={result.Suspicious} total={result.Total}");
            ScanCompleted?.Invoke(fileName, result);
        }
        catch (Exception ex)
        {
            Logger.Log($"ProcessFileAsync exception for {path}: {ex.Message}");
        }
    }

    private static bool WaitUntilReadable(string path, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                if (File.Exists(path))
                {
                    using var fs = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None);
                    return true;
                }
            }
            catch (IOException)
            {
                // still locked by the downloading process
            }
            Thread.Sleep(2000);
        }
        return File.Exists(path);
    }

    public void Dispose() => Stop();
}
