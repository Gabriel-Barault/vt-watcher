using System.Text.Json;

namespace VTWatcherApp;

public static class HistoryStore
{
    private const int MaxEntries = 100;
    private static readonly object Lock = new();

    private static string ConfigDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VTWatcherApp");

    private static string HistoryPath => Path.Combine(ConfigDir, "history.json");

    public static List<HistoryEntry> Load()
    {
        lock (Lock)
        {
            try
            {
                if (!File.Exists(HistoryPath)) return new List<HistoryEntry>();
                var json = File.ReadAllText(HistoryPath);
                return JsonSerializer.Deserialize<List<HistoryEntry>>(json) ?? new List<HistoryEntry>();
            }
            catch
            {
                return new List<HistoryEntry>();
            }
        }
    }

    public static void Add(HistoryEntry entry)
    {
        lock (Lock)
        {
            try
            {
                Directory.CreateDirectory(ConfigDir);
                var entries = Load();
                entries.Insert(0, entry);
                if (entries.Count > MaxEntries)
                    entries = entries.GetRange(0, MaxEntries);

                var json = JsonSerializer.Serialize(entries, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(HistoryPath, json);
            }
            catch (Exception ex)
            {
                Logger.Log($"Failed to save history entry: {ex.Message}");
            }
        }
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
    }
}
