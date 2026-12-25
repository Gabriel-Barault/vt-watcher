using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VTWatcherApp;

public sealed record Update(Version Version, string Page, string? ManifestUrl, string? SetupUrl)
{
    public bool CanInstall => ManifestUrl != null && SetupUrl != null;
}

/// <summary>
/// Looks once a day for a newer GitHub release. Installing needs a click, and the installer must carry a
/// signature made with a private key that is not on GitHub: controlling the repository is not enough to
/// push something to users. The repository comes from UpdateRepo in the csproj; empty = no update check.
/// </summary>
public static class UpdateChecker
{
    private const string SetupName = "VTWatcher-Setup.exe", ManifestName = "update.json";
    private const long MaxSetupBytes = 300L * 1024 * 1024;

    // Settable for tests only.
    public static string ApiBase { get; set; } = "https://api.github.com";
    public static string SiteBase { get; set; } = "https://github.com";
    /// <summary>
    /// X and Y of the P-256 keys an update may be signed with: the everyday key, and a backup kept offline in case
    /// the PC holding the first one is lost.
    /// </summary>
    public static string[] PublicKeys { get; set; } =
    {
        "WtVRfZ7k0B9qEf5M3u2xC0i6kwHVg/Gle4WxAe1R50x9W50r+QK8zPdJBZ+X7ZBE9lO7dto5ZosHPl454V7e1A==",
        "sOHRoLa/aix4c2FVk24bRX4n3rM2NeYBU4vi6M/Mvc0RKioe6tkU641vyekH/otbpKYDiS1AMiXJ0of56wpq6A=="
    };
    public static string Repo { get; set; } = Assembly.GetExecutingAssembly().GetCustomAttributes<AssemblyMetadataAttribute>()
        .FirstOrDefault(a => a.Key == "UpdateRepo")?.Value ?? "";
    public static Version Current { get; set; } = Assembly.GetExecutingAssembly().GetName().Version ?? new Version(1, 0);
    public static string CurrentText => Normal(Current).ToString(3);

    private static string Folder => AppPaths.File("updates");

    /// <summary>The newer release, or null if this is the latest. Throws if GitHub gives no usable answer.</summary>
    public static async Task<Update?> CheckAsync()
    {
        if (Repo.Length == 0) return null;
        using var http = Client(TimeSpan.FromSeconds(30));
        using var doc = JsonDocument.Parse(await http.GetStringAsync($"{ApiBase}/repos/{Repo}/releases/latest"));
        var tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "";
        var page = doc.RootElement.GetProperty("html_url").GetString() ?? "";
        if (!Version.TryParse(tag.TrimStart('v', 'V'), out var latest) || !IsOurs(page)) throw new InvalidDataException("unexpected release data");
        if (Normal(latest) <= Normal(Current)) return null;

        string? Asset(string name)
        {
            if (!doc.RootElement.TryGetProperty("assets", out var assets)) return null;
            foreach (var a in assets.EnumerateArray())
                if (a.GetProperty("name").GetString() == name && a.GetProperty("browser_download_url").GetString() is { } url && IsOurs(url)) return url;
            return null;
        }
        return new Update(Normal(latest), page, Asset(ManifestName), Asset(SetupName));
    }

    /// <summary>Downloads and verifies the installer; returns its path. Throws, leaving nothing behind, if anything is off.</summary>
    public static async Task<string> DownloadAsync(Update update, IProgress<int>? progress, CancellationToken ct)
    {
        using var http = Client(TimeSpan.FromMinutes(30));
        using var manifest = JsonDocument.Parse(await http.GetStringAsync(update.ManifestUrl!, ct));
        var version = manifest.RootElement.GetProperty("version").GetString() ?? "";
        var sha = manifest.RootElement.GetProperty("sha256").GetString() ?? "";
        var signature = Convert.FromBase64String(manifest.RootElement.GetProperty("signature").GetString() ?? "");
        // The version is signed too, so an old, genuine installer cannot be passed off as a new one.
        if (!Verify(SignedText(version, sha), signature)) throw new CryptographicException("the update signature is not valid");
        if (!Version.TryParse(version, out var signed) || Normal(signed) != update.Version) throw new CryptographicException("the update is signed for another version");

        Directory.CreateDirectory(Folder);
        var path = Path.Combine(Folder, $"VTWatcher-Setup-{update.Version}.exe");
        try
        {
            using var response = await http.GetAsync(update.SetupUrl!, HttpCompletionOption.ResponseHeadersRead, ct);
            response.EnsureSuccessStatusCode();
            long total = response.Content.Headers.ContentLength ?? 0, done = 0;
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                await using (var source = await response.Content.ReadAsStreamAsync(ct))
                await using (var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    var buffer = new byte[1 << 17];
                    int read;
                    while ((read = await source.ReadAsync(buffer, ct)) > 0)
                    {
                        if ((done += read) > MaxSetupBytes) throw new InvalidDataException("the update is too large");
                        hash.AppendData(buffer, 0, read);
                        await file.WriteAsync(buffer.AsMemory(0, read), ct);
                        if (total > 0) progress?.Report((int)(done * 100 / total));
                    }
                }
                if (!string.Equals(Convert.ToHexString(hash.GetHashAndReset()), sha, StringComparison.OrdinalIgnoreCase))
                    throw new CryptographicException("the downloaded update is damaged or was changed");
            }
            return path;
        }
        catch
        {
            CleanUp();
            throw;
        }
    }

    /// <summary>Starts the installer. It closes this copy, updates it and starts it again (see VTWatcher.iss).</summary>
    public static void Install(string setup) =>
        Process.Start(new ProcessStartInfo(setup, "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /RELAUNCH=1") { UseShellExecute = false });

    /// <summary>Deletes downloaded installers; one that is still running is left for next time.</summary>
    public static void CleanUp()
    {
        if (!Directory.Exists(Folder)) return;
        foreach (var f in Directory.GetFiles(Folder)) try { File.Delete(f); } catch { /* in use */ }
    }

    // Must match installer/build.ps1.
    public static string SignedText(string version, string sha256) => $"vt-watcher|{version}|{sha256.ToLowerInvariant()}";

    private static bool Verify(string text, byte[] signature) => PublicKeys.Any(k => Verify(k, text, signature));

    private static bool Verify(string publicKey, string text, byte[] signature)
    {
        var key = Convert.FromBase64String(publicKey);
        using var ec = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = key[..32], Y = key[32..] }
        });
        return ec.VerifyData(Encoding.UTF8.GetBytes(text), signature, HashAlgorithmName.SHA256);
    }

    private static bool IsOurs(string url) => url.StartsWith($"{SiteBase}/{Repo}/", StringComparison.OrdinalIgnoreCase);

    private static HttpClient Client(TimeSpan timeout)
    {
        var http = new HttpClient { Timeout = timeout };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("VTWatcher/" + Current);
        return http;
    }

    // 1.1 and 1.1.0.0 are the same release, but Version treats missing parts as -1.
    private static Version Normal(Version v) => new(v.Major, v.Minor, Math.Max(0, v.Build));
}
