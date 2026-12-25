using System.Reflection;
using System.Text.Json;

namespace VTWatcherApp;

/// <summary>
/// Looks once a day for a newer GitHub release and only tells the user; nothing is downloaded or installed.
/// The repository comes from UpdateRepo in the csproj. While that is empty the check is off.
/// </summary>
public static class UpdateChecker
{
    public static string ApiBase { get; set; } = "https://api.github.com";
    public static string Repo { get; set; } = Assembly.GetExecutingAssembly().GetCustomAttributes<AssemblyMetadataAttribute>()
        .FirstOrDefault(a => a.Key == "UpdateRepo")?.Value ?? "";
    public static Version Current { get; set; } = Assembly.GetExecutingAssembly().GetName().Version ?? new Version(1, 0);

    public static async Task<(Version Version, string Page)?> CheckAsync()
    {
        if (Repo.Length == 0) return null;
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("VTWatcher/" + Current);
            using var doc = JsonDocument.Parse(await http.GetStringAsync($"{ApiBase}/repos/{Repo}/releases/latest"));
            var tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "";
            var page = doc.RootElement.GetProperty("html_url").GetString() ?? "";
            if (!Version.TryParse(tag.TrimStart('v', 'V'), out var latest)) return null;
            if (!page.StartsWith($"https://github.com/{Repo}/", StringComparison.OrdinalIgnoreCase)) return null;
            return Normal(latest) > Normal(Current) ? (latest, page) : null;
        }
        catch (Exception ex) { Logger.Log($"Update check failed: {ex.Message}"); return null; }
    }

    // 1.1 and 1.1.0.0 are the same release, but Version treats missing parts as -1.
    private static Version Normal(Version v) => new(v.Major, v.Minor, Math.Max(0, v.Build));
}
