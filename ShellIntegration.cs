using System.IO.Pipes;
using Microsoft.Win32;

namespace VTWatcherApp;

/// <summary>"Scan with VT Watcher" on right-click, for the current user only (no admin rights needed).</summary>
public static class ExplorerMenu
{
    private const string KeyPath = @"Software\Classes\*\shell\VTWatcher";

    public static void Apply(bool enabled)
    {
        try
        {
            if (!enabled) { Registry.CurrentUser.DeleteSubKeyTree(KeyPath, throwOnMissingSubKey: false); return; }
            var exe = Application.ExecutablePath;
            using var key = Registry.CurrentUser.CreateSubKey(KeyPath);
            key.SetValue("MUIVerb", Loc.T("Scan with VT Watcher"));
            key.SetValue("Icon", $"\"{exe}\"");
            using var command = key.CreateSubKey("command");
            command.SetValue("", $"\"{exe}\" --scan \"%1\"");
        }
        catch (Exception ex) { Logger.Log($"Explorer menu: {ex.Message}"); }
    }
}

/// <summary>Hands files from a second launch over to the copy that is already running.</summary>
public static class ScanPipe
{
    private static string Name => "VTWatcherApp_Scan_" + Environment.UserName;

    public static void Listen(Action<string> onPath) => _ = Task.Run(async () =>
    {
        while (true)
        {
            try
            {
                using var server = new NamedPipeServerStream(Name, PipeDirection.In, NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await server.WaitForConnectionAsync();
                using var reader = new StreamReader(server);
                using var limit = new CancellationTokenSource(5000);
                var path = await reader.ReadLineAsync(limit.Token);
                if (!string.IsNullOrWhiteSpace(path)) onPath(path);
            }
            catch (Exception ex)
            {
                Logger.Log($"Scan pipe: {ex.Message}");
                await Task.Delay(500);
            }
        }
    });

    public static bool Send(string path)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", Name, PipeDirection.Out, PipeOptions.CurrentUserOnly);
            client.Connect(10000);
            using var writer = new StreamWriter(client);
            writer.WriteLine(path);
            return true;
        }
        catch (Exception ex) { Logger.Log($"Could not reach the running copy: {ex.Message}"); return false; }
    }
}
