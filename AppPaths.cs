using System.Text.Json;

namespace VTWatcherApp;

/// <summary>Where the app keeps its data. Tests point DataDir at a scratch folder.</summary>
public static class AppPaths
{
    public static string DataDir { get; set; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VTWatcherApp");

    public static string File(string name) => Path.Combine(DataDir, name);
}

/// <summary>JSON files written through a temp file, so a crash mid-write cannot leave a truncated one.</summary>
public static class JsonFile
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true, IncludeFields = true };

    public static T? Load<T>(string path) where T : class
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize<T>(File.ReadAllText(path), Options) : null;
        }
        catch (Exception ex)
        {
            Logger.Log($"Could not read {Path.GetFileName(path)}: {ex.Message}");
            return null;
        }
    }

    public static void Save<T>(string path, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(value, Options));
        File.Move(temp, path, overwrite: true);
    }
}
