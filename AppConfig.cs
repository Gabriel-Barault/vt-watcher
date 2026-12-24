using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace VTWatcherApp;

public class AppConfig
{
    public string ApiKeyEncrypted { get; set; } = "";
    public string WatchFolder { get; set; } =
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) + @"\Downloads";
    public bool IncludeSubfolders { get; set; } = true;
    public List<string> Extensions { get; set; } = new() { ".exe" };

    /// <summary>UI theme: System (follows Windows app mode), Light or Dark. Stored as text in config.json.</summary>
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public ThemeMode ThemeMode { get; set; } = ThemeMode.System;

    /// <summary>UI language: System (follows Windows), English or French.</summary>
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public AppLanguage Language { get; set; } = AppLanguage.System;

    private static string ConfigDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VTWatcherApp");

    private static string ConfigPath => Path.Combine(ConfigDir, "config.json");
    public static string LogPath => Path.Combine(ConfigDir, "vtwatcher.log");

    public static AppConfig Load()
    {
        try
        {
            Directory.CreateDirectory(ConfigDir);
            if (File.Exists(ConfigPath))
            {
                var json = File.ReadAllText(ConfigPath);
                var cfg = JsonSerializer.Deserialize<AppConfig>(json);
                if (cfg != null) return cfg;
            }
        }
        catch { /* fall through to defaults */ }
        return new AppConfig();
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
