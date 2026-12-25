namespace VTWatcherApp;

/// <summary>File types that can run code, grouped the way Settings shows them.</summary>
public static class FileTypes
{
    public static readonly string[] Programs = { ".exe", ".msi", ".scr" };
    public static readonly string[] Scripts = { ".bat", ".cmd", ".ps1", ".vbs", ".js", ".lnk" };
    public static readonly string[] DiscImages = { ".iso" };
    public static readonly string[] Zips = { ".zip" };

    // Archives we cannot open: reported as "not checked" when found inside a zip.
    private static readonly string[] OtherArchives = { ".zip", ".7z", ".rar", ".cab" };

    public static List<string> Defaults() => Programs.Concat(Scripts).Concat(DiscImages).Concat(Zips).ToList();

    public static string Ext(string path) => Path.GetExtension(path).ToLowerInvariant();
    public static bool IsZip(string path) => Zips.Contains(Ext(path));
    public static bool IsScript(string path) => Scripts.Contains(Ext(path));
    public static bool IsArchive(string path) => OtherArchives.Contains(Ext(path));

    /// <summary>Can run code. Unknown files of these types are uploaded without asking.</summary>
    public static bool IsRunnable(string path)
    {
        var e = Ext(path);
        return Programs.Contains(e) || Scripts.Contains(e) || DiscImages.Contains(e);
    }

    /// <summary>
    /// Should the watcher pick this file up? Scripts count only directly in the watched folder: an extracted
    /// code project holds thousands of .js files, which would burn the daily quota and upload private code.
    /// </summary>
    public static bool IsWatched(string path, IEnumerable<string> roots, bool subfolders, ICollection<string> extensions) =>
        roots.Any(root => IsWatched(path, root, subfolders, extensions));

    private static bool IsWatched(string path, string root, bool subfolders, ICollection<string> extensions)
    {
        if (!extensions.Contains(Ext(path))) return false;
        bool direct = string.Equals(Path.TrimEndingDirectorySeparator(Path.GetDirectoryName(path) ?? ""),
            Path.TrimEndingDirectorySeparator(root), StringComparison.OrdinalIgnoreCase);
        return direct || (subfolders && !IsScript(path)
            && path.StartsWith(Path.TrimEndingDirectorySeparator(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
    }
}
