namespace VTWatcherApp;

public static class HistoryStore
{
    private const int MaxEntries = 100;
    private static readonly object Lock = new();

    /// <summary>Raised on whatever thread made the change.</summary>
    public static event Action? Changed;

    private static string HistoryPath => AppPaths.File("history.json");

    public static List<HistoryEntry> Load()
    {
        lock (Lock)
        {
            return JsonFile.Load<List<HistoryEntry>>(HistoryPath) ?? new List<HistoryEntry>();
        }
    }

    /// <summary>Adds an entry on top, replacing an earlier state of the same scan ("not checked" -> verdict).</summary>
    public static void Upsert(HistoryEntry entry)
    {
        lock (Lock)
        {
            try
            {
                var entries = Load();
                if (entry.Id.Length > 0) entries.RemoveAll(e => e.Id == entry.Id);
                entries.Insert(0, entry);
                if (entries.Count > MaxEntries)
                    entries = entries.GetRange(0, MaxEntries);

                JsonFile.Save(HistoryPath, entries);
            }
            catch (Exception ex)
            {
                Logger.Log($"Failed to save history entry: {ex.Message}");
            }
        }
        Changed?.Invoke();
    }

    public static bool HasUnseen() => Load().Any(e => e.Unseen);

    /// <summary>All results, or only one.</summary>
    public static void MarkSeen(string? id = null)
    {
        lock (Lock)
        {
            var entries = Load();
            if (!entries.Any(e => e.Unseen)) return;
            foreach (var e in entries.Where(e => id == null || e.Id == id)) e.Unseen = false;
            try { JsonFile.Save(HistoryPath, entries); }
            catch (Exception ex) { Logger.Log($"Failed to update history: {ex.Message}"); }
        }
        Changed?.Invoke();
    }

    /// <summary>Changes one stored entry in place.</summary>
    public static void Update(string id, Action<HistoryEntry> change)
    {
        lock (Lock)
        {
            var entries = Load();
            var entry = entries.FirstOrDefault(e => e.Id == id && id.Length > 0);
            if (entry == null) return;
            change(entry);
            try { JsonFile.Save(HistoryPath, entries); }
            catch (Exception ex) { Logger.Log($"Failed to update history entry: {ex.Message}"); }
        }
        Changed?.Invoke();
    }

    public static void Clear()
    {
        lock (Lock)
        {
            try
            {
                if (File.Exists(HistoryPath)) File.Delete(HistoryPath);
            }
            catch { /* ignore */ }
        }
        Changed?.Invoke();
    }
}
