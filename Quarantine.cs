using System.Security.Cryptography;

namespace VTWatcherApp;

public class QuarantineItem
{
    public string Id { get; set; } = "";
    public DateTime Date { get; set; }
    public string OriginalPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public long Size { get; set; }
    public string Verdict { get; set; } = "";      // VerdictTier name
    public string Link { get; set; } = "";
    public string? ZoneIdentifier { get; set; }    // Windows' "came from the internet" mark, put back on restore
}

/// <summary>
/// Files moved out of reach. Contents are stored scrambled under a neutral extension, so they cannot be
/// started by accident. Each file has its own .json next to it: clearing the history never orphans one.
/// </summary>
public static class Quarantine
{
    private const byte Mask = 0xA5;
    private static readonly object Lock = new();

    public static event Action? Changed;

    private static string Dir => AppPaths.File("Quarantine");
    private static string DataPath(string id) => Path.Combine(Dir, id + ".vtq");
    private static string InfoPath(string id) => Path.Combine(Dir, id + ".json");

    public static List<QuarantineItem> Load()
    {
        lock (Lock)
        {
            if (!Directory.Exists(Dir)) return new();
            return Directory.GetFiles(Dir, "*.json").Select(JsonFile.Load<QuarantineItem>)
                .Where(i => i != null && File.Exists(DataPath(i.Id))).Select(i => i!)
                .OrderByDescending(i => i.Date).ToList();
        }
    }

    /// <summary>Worth offering for this result: something flagged it, or it hides what it is.</summary>
    public static bool Offered(HistoryEntry e) => e.FileHash.Length > 0
        && (e.ResolvedTier is VerdictTier.Malicious or VerdictTier.Suspicious or VerdictTier.LowConfidence || Advice.For(e).Kind == ToastKind.Suspicious);

    /// <summary>For buttons: moves the file of a history entry in, or says why not. No confirmation: Restore undoes it.</summary>
    public static bool TryAdd(IWin32Window owner, HistoryEntry entry)
    {
        try
        {
            var item = Add(entry.FullPath, entry.FileHash, entry.Tier, entry.Link);
            HistoryStore.Update(entry.Id, x => { x.QuarantineId = item.Id; x.QuarantineFailed = false; });
            return true;
        }
        catch (Exception ex)
        {
            Logger.Log($"Could not quarantine {entry.FullPath}: {ex.Message}");
            MessageBox.Show(owner, Loc.T("Could not move {0} to quarantine. Close it if it is open, then try again.", entry.FileName) + "\n\n" + ex.Message,
                "VT Watcher", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return false;
        }
    }

    public static bool Contains(string id) => id.Length > 0 && File.Exists(DataPath(id));

    /// <summary>
    /// Moves a file in. Throws if it cannot, leaving the original untouched. expectedSha256 makes sure the file
    /// is still the one that was scanned, not something saved under the same name since.
    /// </summary>
    public static QuarantineItem Add(string path, string expectedSha256, string verdict, string link)
    {
        QuarantineItem item;
        lock (Lock)
        {
            Directory.CreateDirectory(Dir);
            item = new QuarantineItem
            {
                Id = Guid.NewGuid().ToString("N"), Date = DateTime.Now, OriginalPath = path,
                Verdict = verdict, Link = link, ZoneIdentifier = ReadZone(path)
            };
            try
            {
                // Nobody else may read or run it while we copy; sharing Delete lets us remove it before letting go.
                using var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Delete);
                item.Size = source.Length;
                item.Sha256 = CopyMasked(source, DataPath(item.Id), hashInput: true);
                if (!string.Equals(item.Sha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("the file changed since it was scanned");
                JsonFile.Save(InfoPath(item.Id), item);
                if (File.GetAttributes(path).HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(path, FileAttributes.Normal);
                File.Delete(path);
            }
            catch
            {
                TryDelete(DataPath(item.Id));
                TryDelete(InfoPath(item.Id));
                throw;
            }
        }
        Logger.Log($"Quarantined {path}");
        Changed?.Invoke();
        return item;
    }

    /// <summary>Puts a file back and returns where; next to an existing file of the same name it gets a number.</summary>
    public static string Restore(string id)
    {
        string target;
        lock (Lock)
        {
            var item = JsonFile.Load<QuarantineItem>(InfoPath(id)) ?? throw new FileNotFoundException("quarantine record missing");
            var folder = Path.GetDirectoryName(item.OriginalPath)!;
            Directory.CreateDirectory(folder);
            target = item.OriginalPath;
            for (int n = 1; File.Exists(target); n++)
                target = Path.Combine(folder, $"{Path.GetFileNameWithoutExtension(item.OriginalPath)} ({n}){Path.GetExtension(item.OriginalPath)}");

            // Under a temporary name first, so the watcher sees only the finished file.
            var temp = target + ".vtrestore";
            try
            {
                using (var source = File.OpenRead(DataPath(id)))
                    if (CopyMasked(source, temp, hashInput: false) != item.Sha256)
                        throw new IOException("the stored copy is damaged");
                if (item.ZoneIdentifier != null)
                    try { File.WriteAllText(temp + ":Zone.Identifier", item.ZoneIdentifier); } catch { /* not NTFS */ }
                RestoredFiles.Announce(target, temp);
                File.Move(temp, target);
            }
            catch { TryDelete(temp); throw; }
            TryDelete(DataPath(id));
            TryDelete(InfoPath(id));
        }
        Logger.Log($"Restored {target} from quarantine");
        Changed?.Invoke();
        return target;
    }

    public static void Delete(string id)
    {
        lock (Lock)
        {
            File.Delete(DataPath(id));
            TryDelete(InfoPath(id));
        }
        Logger.Log($"Deleted quarantined file {id}");
        Changed?.Invoke();
    }

    /// <summary>Copies while flipping bits; returns the SHA-256 of the unscrambled side.</summary>
    private static string CopyMasked(Stream source, string target, bool hashInput)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var output = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.None);
        var buffer = new byte[1 << 17];
        int read;
        while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (hashInput) hash.AppendData(buffer, 0, read);
            for (int i = 0; i < read; i++) buffer[i] ^= Mask;
            if (!hashInput) hash.AppendData(buffer, 0, read);
            output.Write(buffer, 0, read);
        }
        output.Flush(flushToDisk: true);   // the original is deleted next
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    private static string? ReadZone(string path)
    {
        try { return File.ReadAllText(path + ":Zone.Identifier"); } catch { return null; }
    }

    private static void TryDelete(string path) { try { File.Delete(path); } catch { /* best effort */ } }
}

/// <summary>Lets the watcher know a restored file is not a new download; otherwise it would be quarantined again.</summary>
public static class RestoredFiles
{
    public static event Action<string, FileInfo>? Restored;
    public static void Announce(string target, string temp) => Restored?.Invoke(target, new FileInfo(temp));
}
