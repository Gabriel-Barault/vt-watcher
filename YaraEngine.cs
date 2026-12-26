using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace VTWatcherApp;

/// <summary>
/// Matches files against the downloaded rules with YARA-X. It runs in a second, short-lived copy of this program
/// (--yara): the rules take over 100 MB of memory, and a file crafted to break the engine can't take the app down.
/// </summary>
public static class YaraEngine
{
    public const string Argument = "--yara";
    private const int MaxRulesBytes = 100 * 1024 * 1024;
    private const long MaxEntryBytes = 200L * 1024 * 1024;   // a program inside a zip is unpacked in memory
    private static readonly SemaphoreSlim OneAtATime = new(1);
    public static TimeSpan Limit { get; set; } = TimeSpan.FromMinutes(3);

    public class Request { public string Rules = ""; public string File = ""; public List<string>? Entries; }
    /// <summary>Matches has one list per entry, or one for the file itself. A null list = that one could not be checked.</summary>
    public class Answer { public int Count; public List<List<string>?> Matches = new(); public string Error = ""; }
    private static readonly JsonSerializerOptions Json = new() { IncludeFields = true };

    /// <summary>Asks the helper process. An empty File only loads the rules. Null, with a line in the log, if it failed.</summary>
    public static async Task<Answer?> AskAsync(Request request, CancellationToken ct)
    {
        await OneAtATime.WaitAsync(ct);
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(Limit);
            using var p = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, Argument)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true,
                StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8
            })!;
            try
            {
                try { p.PriorityClass = ProcessPriorityClass.BelowNormal; } catch { /* already gone */ }
                await p.StandardInput.WriteAsync(JsonSerializer.Serialize(request, Json).AsMemory(), limit.Token);
                p.StandardInput.Close();
                var text = await p.StandardOutput.ReadToEndAsync(limit.Token);
                await p.WaitForExitAsync(limit.Token);
                var answer = text.Length > 0 ? JsonSerializer.Deserialize<Answer>(text, Json) : null;
                if (answer is { Error: "" }) return answer;
                Logger.Log($"Malware rules: {answer?.Error ?? "the helper stopped, code " + p.ExitCode}");
            }
            finally { try { if (!p.HasExited) p.Kill(); } catch { /* already gone */ } }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested) { Logger.Log($"Malware rules: {ex.Message}"); }
        finally { OneAtATime.Release(); }
        return null;
    }

    // ---------- in the helper process ----------

    public static void Serve()
    {
        var answer = new Answer();
        try
        {
            using var input = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8);
            Run(JsonSerializer.Deserialize<Request>(input.ReadToEnd(), Json)!, answer);
        }
        catch (Exception ex) { answer.Error = ex.Message; }
        using var output = Console.OpenStandardOutput();
        output.Write(JsonSerializer.SerializeToUtf8Bytes(answer, Json));
    }

    private static void Run(Request request, Answer answer)
    {
        var rules = Compile(ReadRules(request.Rules));
        answer.Count = yrx_rules_count(rules);
        if (request.File.Length == 0) return;
        if (yrx_scanner_create(rules, out var scanner) != 0) throw new InvalidOperationException("no scanner");
        yrx_scanner_set_timeout(scanner, 60);
        var found = new List<string>();
        RuleCallback onMatch = (rule, _) =>
        {
            if (yrx_rule_identifier(rule, out var name, out var length) == 0) found.Add(Marshal.PtrToStringUTF8(name, (int)length));
        };
        yrx_scanner_on_matching_rule(scanner, onMatch, IntPtr.Zero);
        List<string>? Result(int code) => code == 0 ? found.Distinct().ToList() : null;

        if (request.Entries == null) answer.Matches.Add(Result(yrx_scanner_scan_file(scanner, request.File)));
        else
        {
            using var zip = ZipFile.OpenRead(request.File);
            foreach (var wanted in request.Entries)
            {
                found.Clear();
                var entry = zip.Entries.FirstOrDefault(e => e.FullName == wanted);
                if (entry == null || entry.Length > MaxEntryBytes) { answer.Matches.Add(null); continue; }
                var data = ReadAtMost(entry, (int)entry.Length);
                answer.Matches.Add(data == null ? null : Result(yrx_scanner_scan(scanner, data, (nuint)data.Length)));
            }
        }
        GC.KeepAlive(onMatch);
        // The process ends here, which frees everything.
    }

    /// <summary>
    /// The rules contain pieces of real malware, so antivirus programs take the unpacked file for a virus.
    /// They stay zipped on disk and are only ever unpacked in memory.
    /// </summary>
    private static byte[] ReadRules(string path)
    {
        using var zip = ZipFile.OpenRead(path);
        var entry = zip.Entries.Single(e => e.Name.EndsWith(".yar", StringComparison.OrdinalIgnoreCase));
        if (entry.Length > MaxRulesBytes) throw new InvalidDataException("the rules are too large");
        return ReadAtMost(entry, (int)entry.Length) ?? throw new InvalidDataException("the rules are damaged");
    }

    /// <summary>Null if the entry holds more or less than it says.</summary>
    private static byte[]? ReadAtMost(ZipArchiveEntry entry, int length)
    {
        using var s = entry.Open();
        var data = new byte[length];
        return s.ReadAtLeast(data, length, throwOnEndOfStream: false) == length && s.ReadByte() < 0 ? data : null;
    }

    private static IntPtr Compile(byte[] source)
    {
        const uint relaxedRegex = 2, noIncludes = 32;   // includes would let rules read other files
        if (yrx_compiler_create(relaxedRegex | noIncludes, out var compiler) != 0) throw new InvalidOperationException("no compiler");
        Array.Resize(ref source, source.Length + 1);   // C string
        // An error means that single rules were left out; YaraRules checks how many remain.
        yrx_compiler_add_source(compiler, source);
        var rules = yrx_compiler_build(compiler);
        yrx_compiler_destroy(compiler);
        return rules != IntPtr.Zero ? rules : throw new InvalidDataException("the rules can't be used");
    }

    private const string Dll = "yara_x_capi";
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate void RuleCallback(IntPtr rule, IntPtr data);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int yrx_compiler_create(uint flags, out IntPtr compiler);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int yrx_compiler_add_source(IntPtr compiler, byte[] source);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern IntPtr yrx_compiler_build(IntPtr compiler);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern void yrx_compiler_destroy(IntPtr compiler);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int yrx_rules_count(IntPtr rules);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int yrx_scanner_create(IntPtr rules, out IntPtr scanner);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int yrx_scanner_set_timeout(IntPtr scanner, ulong seconds);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int yrx_scanner_on_matching_rule(IntPtr scanner, RuleCallback callback, IntPtr data);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int yrx_scanner_scan(IntPtr scanner, byte[] data, nuint length);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int yrx_scanner_scan_file(IntPtr scanner, [MarshalAs(UnmanagedType.LPUTF8Str)] string path);
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int yrx_rule_identifier(IntPtr rule, out IntPtr name, out nuint length);
}
