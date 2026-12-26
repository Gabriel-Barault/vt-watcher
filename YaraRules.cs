using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;

namespace VTWatcherApp;

/// <summary>
/// Downloads the YARA Forge "Core" rules from the project's GitHub releases into the app's data folder and keeps
/// them up to date. They are not part of the installer because many of them come without a license to pass them on.
/// </summary>
public static class YaraRules
{
    private const string Repo = "YARAHQ/yara-forge", AssetName = "yara-forge-rules-core.zip";
    private const int MaxBytes = 30 * 1024 * 1024;
    private static readonly TimeSpan Every = TimeSpan.FromDays(7);

    // Settable for tests only.
    public static string ApiBase { get; set; } = "https://api.github.com";
    public static string SiteBase { get; set; } = "https://github.com";
    public static int MinRules { get; set; } = 1000;

    public class Info { public string Tag = "", Sha256 = ""; public int Count; public DateTime Checked; }

    private static readonly SemaphoreSlim Gate = new(1);
    public static event Action? Changed;
    public static bool Busy { get; private set; }
    public static bool Failed { get; private set; }

    public static string Folder => AppPaths.File("yara");
    public static string FilePath => Path.Combine(Folder, AssetName);
    private static string InfoPath => Path.Combine(Folder, "rules.json");
    private static Info? Installed => JsonFile.Load<Info>(InfoPath);
    public static bool Available => File.Exists(FilePath);

    /// <summary>Weekly unless asked. Never throws; keeps the rules it has if anything goes wrong.</summary>
    public static async Task UpdateAsync(bool asked)
    {
        if (!await Gate.WaitAsync(0)) return;
        try
        {
            var have = Installed;
            // Also when the file has disappeared: if an antivirus removed it, fetching it every hour would raise an alert every hour.
            if (!asked && have != null && DateTime.UtcNow - have.Checked < Every) return;
            Busy = true; Failed = false;
            Changed?.Invoke();
            await DownloadAsync(have);
        }
        catch (Exception ex)
        {
            Failed = true;
            Logger.Log($"Malware rules not updated: {ex.Message}");
        }
        finally
        {
            Busy = false;
            Gate.Release();
            Changed?.Invoke();
        }
    }

    private static async Task DownloadAsync(Info? have)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(5), MaxResponseContentBufferSize = MaxBytes };
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("VTWatcher", UpdateChecker.CurrentText));
        using var doc = JsonDocument.Parse(await http.GetStringAsync($"{ApiBase}/repos/{Repo}/releases/latest"));
        var tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "";
        var asset = doc.RootElement.GetProperty("assets").EnumerateArray().First(a => a.GetProperty("name").GetString() == AssetName);
        var url = asset.GetProperty("browser_download_url").GetString() ?? "";
        var digest = asset.GetProperty("digest").GetString() ?? "";
        if (!url.StartsWith($"{SiteBase}/{Repo}/releases/download/", StringComparison.OrdinalIgnoreCase) || !digest.StartsWith("sha256:"))
            throw new InvalidDataException("unexpected release data");
        var sha = digest["sha256:".Length..].ToLowerInvariant();

        if (have == null || have.Sha256 != sha || !Available)
        {
            var bytes = await http.GetByteArrayAsync(url);
            if (Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant() != sha) throw new InvalidDataException("the download is damaged");
            Directory.CreateDirectory(Folder);
            var temp = FilePath + ".new";
            try
            {
                await File.WriteAllBytesAsync(temp, bytes);
                // Try them before they replace rules that work.
                var test = await YaraEngine.AskAsync(new() { Rules = temp }, default);
                if (test == null || test.Count < MinRules) throw new InvalidDataException($"the new rules don't work ({test?.Count ?? 0} usable)");
                File.Move(temp, FilePath, overwrite: true);
                have = new Info { Tag = tag, Sha256 = sha, Count = test.Count };
                Logger.Log($"Malware rules {tag} installed: {test.Count} rules");
            }
            finally { File.Delete(temp); }
        }
        have.Checked = DateTime.UtcNow;
        JsonFile.Save(InfoPath, have);
    }

    /// <summary>For Settings.</summary>
    public static string Describe()
    {
        if (Busy) return Loc.T("Downloading the rules...");
        if (Available && Installed is { } i)
        {
            var date = i.Tag.Length == 8 && i.Tag.All(char.IsAsciiDigit) ? $"{i.Tag[..4]}-{i.Tag[4..6]}-{i.Tag[6..]}" : i.Tag;
            return Loc.T(Failed ? "{0} rules from {1}. The update failed, it will be tried again." : "{0} rules, version of {1}", i.Count, date);
        }
        return Loc.T(Failed ? "The download failed. It will be tried again." : "Not downloaded yet");
    }
}

/// <summary>Turns a rule name such as MALPEDIA_Win_Agent_Tesla_Auto into something readable.</summary>
public static class YaraNames
{
    private static readonly string[] TwoPartSources = { "SIGNATURE_BASE", "FIREEYE_RT", "ARKBIRD_SOLG", "TRELLIX_ARC", "CHECK_POINT", "TELEKOM_SECURITY" };
    private static readonly HashSet<string> Malware = new(StringComparer.OrdinalIgnoreCase)
        { "MAL", "MALWARE", "RAN", "RANSOM", "RANSOMWARE", "INFOSTEALER", "STEALER", "TROJAN", "RAT", "BACKDOOR", "BOT", "BOTNET", "WIPER", "KEYLOGGER", "LOADER", "DROPPER", "CRIME" };
    private static readonly HashSet<string> Tool = new(StringComparer.OrdinalIgnoreCase) { "HKTL", "TOOL", "HACKTOOL", "RMM", "PUA", "INDICATOR" };
    // Anything about a technique, a vulnerability or a mere suspicion names no program.
    private static readonly HashSet<string> Vague = new(StringComparer.OrdinalIgnoreCase)
        { "SUSP", "SUSPICIOUS", "EXPL", "EXPLOIT", "EXP", "CVE", "POC", "OBFUS", "OBF", "PACKED", "GENERIC", "GEN" };
    private static readonly HashSet<string> Noise = new(StringComparer.OrdinalIgnoreCase)
    {
        "WIN", "WIN32", "WIN64", "WINDOWS", "LNX", "LIN", "LINUX", "ELF", "MACOS", "OSX", "ANDROID", "MSIL", "NET", "X86", "X64", "PE", "EXE", "DLL", "AUTO", "APT", "UNC",
        "STRINGS", "STRING", "PAYLOAD", "BYTECODES", "GUID", "NAME", "RULE", "SMA", "PWS", "PET", "SCN", "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUNE", "JUL", "JULY",
        "AUG", "SEP", "SEPT", "OCT", "NOV", "DEC"
    };

    public enum Kind { Malware, Tool, Other }

    public static (Kind Kind, string Name) Read(string rule)
    {
        var source = TwoPartSources.FirstOrDefault(s => rule.StartsWith(s + "_", StringComparison.OrdinalIgnoreCase)) ?? rule.Split('_')[0];
        var parts = rule.Length > source.Length ? rule[(source.Length + 1)..].Split('_', StringSplitOptions.RemoveEmptyEntries) : new[] { rule };
        var plain = string.Join(" ", parts);
        if (parts.Any(Vague.Contains)) return (Kind.Other, plain);
        var kind = parts.Any(Tool.Contains) ? Kind.Tool
            : source.Equals("MALPEDIA", StringComparison.OrdinalIgnoreCase) || parts.Any(Malware.Contains) ? Kind.Malware : Kind.Other;
        if (kind == Kind.Other) return (kind, plain);
        var name = parts.Where(p => !Noise.Contains(p) && !Tool.Contains(p) && !(Malware.Contains(p) && p.ToUpperInvariant() is not ("RAT" or "LOADER" or "STEALER" or "BOT"))
            && !p.All(char.IsAsciiDigit) && !IsDate(p)).Take(3).ToList();
        return name.Count == 0 || name.All(Malware.Contains) ? (Kind.Other, plain) : (kind, string.Join(" ", name));
    }

    private static bool IsDate(string p) => p.Length is >= 5 and <= 6 && p[^2..].All(char.IsAsciiDigit) && Noise.Contains(p[..^2]);

    /// <summary>One plain sentence per kind: malware first, then tools, then the rest.</summary>
    public static IEnumerable<string> Explain(IEnumerable<string> rules)
    {
        foreach (var g in rules.Select(Read).GroupBy(r => r.Kind).OrderBy(g => g.Key))
        {
            var names = string.Join(", ", g.Select(r => r.Name).Distinct(StringComparer.OrdinalIgnoreCase).Take(3));
            yield return g.Key switch
            {
                Kind.Malware => Loc.T("It looks like known malware: {0}.", names),
                Kind.Tool => Loc.T("It looks like a tool that hackers use: {0}.", names),
                _ => Loc.T("It matches a rule for suspicious files: {0}.", names)
            };
        }
    }
}
