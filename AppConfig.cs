using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace VTWatcherApp;

public class AppConfig
{
    public string ApiKeyEncrypted { get; set; } = "";
    public List<string> WatchFolders { get; set; } = new();
    /// <summary>The single folder of versions before 1.2; only read, to fill WatchFolders.</summary>
    public string? WatchFolder { get; set; }
    public bool IncludeSubfolders { get; set; } = true;
    public List<string> Extensions { get; set; } = FileTypes.Defaults();

    /// <summary>Move files with a DANGER verdict to quarantine automatically. Off unless the user turns it on.</summary>
    public bool QuarantineDangerous { get; set; }

    /// <summary>Also match files against malware rules on this PC (see YaraRules).</summary>
    public bool LocalRules { get; set; } = true;

    /// <summary>"Scan with VT Watcher" in the right-click menu of files.</summary>
    public bool ExplorerMenu { get; set; } = true;

    public bool StartWithWindows { get; set; } = true;

    /// <summary>0 in files written before 1.1, which only knew .exe and .msi.</summary>
    public int ConfigVersion { get; set; }

    /// <summary>UI theme: System (follows Windows app mode), Light or Dark. Stored as text in config.json.</summary>
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public ThemeMode ThemeMode { get; set; } = ThemeMode.System;

    /// <summary>UI language: System (follows Windows), English or French.</summary>
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public AppLanguage Language { get; set; } = AppLanguage.System;

    private static string ConfigDir => AppPaths.DataDir;
    private static string ConfigPath => AppPaths.File("config.json");
    public static string LogPath => AppPaths.File("vtwatcher.log");

    public static AppConfig Load()
    {
        try
        {
            Directory.CreateDirectory(ConfigDir);
            if (File.Exists(ConfigPath))
            {
                var json = File.ReadAllText(ConfigPath);
                var cfg = JsonSerializer.Deserialize<AppConfig>(json);
                if (cfg != null) return Upgrade(cfg);
            }
        }
        catch { /* fall through to defaults */ }
        return Upgrade(new AppConfig());
    }

    private static AppConfig Upgrade(AppConfig cfg)
    {
        if (cfg.ConfigVersion < 2)
        {
            cfg.Extensions = FileTypes.Defaults();
            cfg.ConfigVersion = 2;
        }
        if (cfg.WatchFolders.Count == 0)
            cfg.WatchFolders.Add(string.IsNullOrWhiteSpace(cfg.WatchFolder)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads") : cfg.WatchFolder);
        cfg.WatchFolder = null;
        return cfg;
    }

    public void Save()
    {
        Directory.CreateDirectory(ConfigDir);
        var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(ConfigPath, json);
    }

    public string GetApiKeyPlain()
    {
        if (string.IsNullOrWhiteSpace(ApiKeyEncrypted)) return "";
        try
        {
            var encrypted = Convert.FromBase64String(ApiKeyEncrypted);
            var plain = ProtectedData.Unprotect(encrypted, null, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return "";
        }
    }

    public void SetApiKeyPlain(string plainKey)
    {
        if (string.IsNullOrWhiteSpace(plainKey))
        {
            ApiKeyEncrypted = "";
            return;
        }
        var bytes = Encoding.UTF8.GetBytes(plainKey.Trim());
        var encrypted = ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser);
        ApiKeyEncrypted = Convert.ToBase64String(encrypted);
    }

    public bool HasApiKey() => !string.IsNullOrWhiteSpace(ApiKeyEncrypted) && !string.IsNullOrWhiteSpace(GetApiKeyPlain());
}
