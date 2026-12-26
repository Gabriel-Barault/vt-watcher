using System.IO.Compression;
using System.Security.Cryptography;

namespace VTWatcherApp;

/// <summary>One thing to look up: the file itself, or one program inside a zip.</summary>
public class ScanItem
{
    public string? Entry;          // full name inside the zip; null = the file itself
    public string Hash = "";
    public long Length;
    public string? AnalysisId;
    public ScanResult? Result;
    public bool TooLarge;
    public List<string> LocalRules = new();   // malware rules matched on this PC
}

public class ScanJob
{
    public string Id = "";
    public string Path = "";
    public bool Manual;            // asked for by the user: always report back
    public bool Prepared;
    public string FileHash = "";
    public List<ScanItem> Items = new();
    public int Skipped;            // things inside a zip that could not be checked
    public bool Locked;            // password-protected zip
    public FileOrigin? Origin;     // read while preparing: quarantine may move the file later
    public bool? UploadAllowed;    // answer to "share this document with VirusTotal?"
    public int Attempts;
    public DateTime FirstSeen;
    public DateTime? UploadedAt;
    public bool ToldNotChecked, ToldPending, ToldUploading, ToldLocal;
    public bool LocalTried, LocalChecked;

    [System.Text.Json.Serialization.JsonIgnore] public DateTime Next;
    [System.Text.Json.Serialization.JsonIgnore] public bool Running;
    [System.Text.Json.Serialization.JsonIgnore] public VtFailure? Failure;
}

public enum WatchState { Active, NoKey, FolderMissing, BadKey, Waiting }

/// <summary>
/// Finds new files and scans them. Jobs are saved to queue.json and stay there until they have an answer, so
/// being offline, over quota, slow or restarted delays a scan but never loses it.
/// Events are raised on background threads.
/// </summary>
public sealed class ScanService : IDisposable
{
    // Changed by tests only.
    public static TimeSpan SettleDelay { get; set; } = TimeSpan.FromSeconds(3);
    public static TimeSpan PollDelay { get; set; } = TimeSpan.FromSeconds(20);
    public static TimeSpan PendingNotice { get; set; } = TimeSpan.FromMinutes(5);
    public static TimeSpan SweepEvery { get; set; } = TimeSpan.FromMinutes(10);
    public static TimeSpan FolderCheckEvery { get; set; } = TimeSpan.FromSeconds(15);
    public static TimeSpan[] RetryDelays { get; set; } =
    {
        TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15), TimeSpan.FromHours(1)
    };
    private static readonly TimeSpan GiveUpAfter = TimeSpan.FromDays(7);
    private const int MaxItemsPerZip = 25;

    private readonly object _lock = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _slots = new(3);
    private readonly HashSet<string> _settling = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ScanJob> _jobs;
    private KnownFiles _known;
    private AppConfig _config;
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _sweepNow = true;
    private WatchState _state;
    private int _waiting;

    /// <summary>A scan reached an answer. The entry is already in the history.</summary>
    public event Action<HistoryEntry, bool>? Finished;
    public event Action<string, VtFailure>? NotChecked;      // file name; it stays queued
    public event Action<string>? Uploading;              // unknown to VirusTotal: the answer takes minutes, not seconds
    public event Action<HistoryEntry>? LocalMatch;       // a malware rule matched and VirusTotal has no answer yet
    public event Action<string>? StillPending;
    public event Action<string, string>? ConsentNeeded;      // job id, file name
    public event Action? StateChanged;

    private static string QueuePath => AppPaths.File("queue.json");
    private static string KnownPath => AppPaths.File("known.json");

    public ScanService(AppConfig config)
    {
        _config = config;
        _jobs = JsonFile.Load<List<ScanJob>>(QueuePath) ?? new();
        _known = JsonFile.Load<KnownFiles>(KnownPath) ?? new();
        if (_known.Scope is { Folder: { } single, Folders.Count: 0 } scope) { scope.Folders.Add(single); scope.Folder = null; }   // 1.1 format
        _known.Files = new Dictionary<string, string>(_known.Files, StringComparer.OrdinalIgnoreCase);
        RestoredFiles.Restored += OnRestored;
    }

    public void Start()
    {
        RefreshState();
        _ = Task.Run(LoopAsync);
    }

    public (WatchState State, int Waiting) Status { get { lock (_lock) return (_state, _waiting); } }

    public void UpdateConfig(AppConfig config)
    {
        lock (_lock)
        {
            _config = config;
            CloseWatchers();
            // The key or connection may be fixed now: try everything again straight away.
            foreach (var j in _jobs) { j.Next = default; j.Attempts = 0; j.Failure = null; }
        }
        _sweepNow = true;
        RefreshState();
    }

    /// <summary>Scan a file the user picked, whatever its type. id reuses an existing history entry.</summary>
    public void ScanNow(string path, string? id = null)
    {
        lock (_lock)
        {
            var existing = _jobs.FirstOrDefault(j => string.Equals(j.Path, path, StringComparison.OrdinalIgnoreCase));
            if (existing != null) { existing.Manual = true; existing.ToldNotChecked = false; existing.Next = default; return; }
            _jobs.Insert(0, new ScanJob { Id = id ?? NewId(), Path = path, Manual = true, FirstSeen = DateTime.UtcNow });
            SaveQueue();
        }
        RefreshState();
    }

    public void AnswerConsent(string jobId, bool allowed)
    {
        lock (_lock)
        {
            var job = _jobs.FirstOrDefault(j => j.Id == jobId);
            if (job == null) return;
            job.UploadAllowed = allowed;
            job.Next = default;
            SaveQueue();
        }
    }

    private static string NewId() => Guid.NewGuid().ToString("N");

    // ---------- main loop ----------

    private async Task LoopAsync()
    {
        DateTime nextSweep = default, nextFolderCheck = default;
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                var now = DateTime.UtcNow;
                if (now >= nextFolderCheck || _sweepNow)
                {
                    nextFolderCheck = now + FolderCheckEvery;
                    if (EnsureWatchers()) _sweepNow = true;
                    RefreshState();
                }
                if (_sweepNow || now >= nextSweep)
                {
                    _sweepNow = false;
                    nextSweep = now + SweepEvery;
                    Sweep();
                }
                StartDueJobs(now);
            }
            catch (Exception ex) { Logger.Log($"Scan loop: {ex}"); }
            try { await Task.Delay(250, _stop.Token); } catch (OperationCanceledException) { }
        }
    }

    private void StartDueJobs(DateTime now)
    {
        List<ScanJob> due;
        lock (_lock)
        {
            due = _jobs.Where(j => !j.Running && j.Next <= now).OrderByDescending(j => j.Manual)
                .ThenBy(j => FileTypes.IsScript(j.Path)).Take(_slots.CurrentCount).ToList();
            foreach (var j in due) j.Running = true;
        }
        foreach (var job in due)
            _ = Task.Run(async () =>
            {
                await _slots.WaitAsync();
                try { await StepAsync(job, _stop.Token); }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    Logger.Log($"Unexpected scan error for {job.Path}: {ex}");
                    Fail(job, VtFailure.Server, ex.Message);
                }
                finally { job.Running = false; _slots.Release(); }
            });
    }

    // ---------- finding files ----------

    /// <summary>Watches every folder that exists. True when a watcher was just created.</summary>
    private bool EnsureWatchers()
    {
        lock (_lock)
        {
            bool created = false;
            foreach (var folder in _config.WatchFolders)
            {
                if (!Directory.Exists(folder)) { CloseWatcher(folder); continue; }
                if (_watchers.ContainsKey(folder)) continue;
                FileSystemWatcher? w = null;
                try
                {
                    w = new FileSystemWatcher(folder)
                    {
                        IncludeSubdirectories = _config.IncludeSubfolders,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite,
                        InternalBufferSize = 64 * 1024
                    };
                    var mine = w;
                    w.Created += (s, e) => Detected(e.FullPath);
                    w.Renamed += (s, e) => Detected(e.FullPath);   // browsers download under a temporary name, then rename
                    w.Error += (s, e) =>
                    {
                        lock (_lock) if (_watchers.TryGetValue(folder, out var now) && ReferenceEquals(now, mine)) CloseWatcher(folder);
                        _sweepNow = true;
                    };
                    w.EnableRaisingEvents = true;
                }
                catch (Exception ex) { w?.Dispose(); Logger.Log($"Cannot watch {folder}: {ex.Message}"); continue; }
                _watchers[folder] = w;
                created = true;
                Logger.Log($"Watching {folder} (subfolders={_config.IncludeSubfolders}, types={string.Join(",", _config.Extensions)})");
            }
            return created;
        }
    }

    private void CloseWatcher(string folder) { if (_watchers.Remove(folder, out var w)) w.Dispose(); }
    private void CloseWatchers() { foreach (var f in _watchers.Keys.ToList()) CloseWatcher(f); }

    /// <summary>
    /// Compares the folders with the list of files already seen, which finds what arrived while the app was
    /// closed and any event Windows dropped. The first time (or for newly added file types) existing files are
    /// only recorded: turning the app on must not upload years of old downloads.
    /// </summary>
    private void Sweep()
    {
        AppConfig cfg; Scope? old;
        lock (_lock) { cfg = _config; old = _known.Scope; }
        var here = cfg.WatchFolders.Where(Directory.Exists).ToList();
        if (here.Count == 0) return;

        var options = new EnumerationOptions
        {
            IgnoreInaccessible = true, RecurseSubdirectories = cfg.IncludeSubfolders, MaxRecursionDepth = 12, AttributesToSkip = 0
        };
        var present = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var fresh = new List<string>();
        foreach (var file in here.SelectMany(f => new DirectoryInfo(f).EnumerateFiles("*", options)))
        {
            if (!FileTypes.IsWatched(file.FullName, here, cfg.IncludeSubfolders, cfg.Extensions)) continue;
            string stamp;
            try { stamp = Stamp(file); } catch (IOException) { continue; }
            bool known;
            lock (_lock) known = _known.Files.TryGetValue(file.FullName, out var s) && s == stamp;
            if (known || old == null || !FileTypes.IsWatched(file.FullName, old.Folders, old.Subfolders, old.Extensions))
                present[file.FullName] = stamp;
            else fresh.Add(file.FullName);
        }

        lock (_lock)
        {
            if (!ReferenceEquals(cfg, _config)) { _sweepNow = true; return; }   // settings changed meanwhile
            // Files recorded by Detected while we were enumerating must survive the rebuild.
            // So must those in a folder that is missing right now: when a USB drive comes back, its files are not new.
            var away = cfg.WatchFolders.Except(here, StringComparer.OrdinalIgnoreCase).ToList();
            foreach (var (path, stamp) in _known.Files)
                if (!present.ContainsKey(path) && (File.Exists(path) || away.Any(f => IsUnder(path, f)))) present[path] = stamp;
            _known.Files = present;
            _known.Scope = new Scope
            {
                // A folder counts as recorded only once it has really been listed.
                Folders = here.Concat(away.Where(f => old != null && old.Folders.Contains(f, StringComparer.OrdinalIgnoreCase))).ToList(),
                Subfolders = cfg.IncludeSubfolders, Extensions = cfg.Extensions.ToList()
            };
            SaveKnown();
        }
        foreach (var path in fresh) Detected(path);
    }

    private static bool IsUnder(string path, string folder) =>
        path.StartsWith(Path.TrimEndingDirectorySeparator(folder) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static string Stamp(FileInfo f) => $"{f.Length}|{f.LastWriteTimeUtc.Ticks}";

    private void OnRestored(string target, FileInfo restored)
    {
        lock (_lock) { _known.Files[target] = Stamp(restored); SaveKnown(); }
    }

    private void Detected(string path)
    {
        lock (_lock)
        {
            if (!FileTypes.IsWatched(path, _config.WatchFolders, _config.IncludeSubfolders, _config.Extensions))
            {
                // A whole folder moved in raises one event for the folder, none for its files.
                if (_config.IncludeSubfolders && Directory.Exists(path)) _sweepNow = true;
                return;
            }
            if (!_settling.Add(path)) return;
        }
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(SettleDelay, _stop.Token);
                // Not ready after 2 minutes: leave it unknown, the next sweep picks it up again.
                if (await WaitUntilWrittenAsync(path, TimeSpan.FromMinutes(2))) Enqueue(path);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { Logger.Log($"Could not queue {path}: {ex.Message}"); }
            finally { lock (_lock) _settling.Remove(path); }
        });
    }

    private void Enqueue(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists || info.Length == 0) return;   // browsers reserve the final name with an empty file
        var stamp = Stamp(info);
        lock (_lock)
        {
            if (_known.Files.TryGetValue(path, out var s) && s == stamp) return;
            _jobs.RemoveAll(j => !j.Running && string.Equals(j.Path, path, StringComparison.OrdinalIgnoreCase));   // replaced file
            _jobs.Add(new ScanJob { Id = NewId(), Path = path, FirstSeen = DateTime.UtcNow });
            SaveQueue();   // before SaveKnown: a crash in between rescans the file instead of losing it
            _known.Files[path] = stamp;
            SaveKnown();
        }
        Logger.Log($"Detected new file: {path}");
        RefreshState();
    }

    private async Task<bool> WaitUntilWrittenAsync(string path, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (File.Exists(path))
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);   // fails while someone writes
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            if (DateTime.UtcNow >= deadline) return false;
            await Task.Delay(1000, _stop.Token);
        }
        return false;
    }

    // ---------- scanning ----------

    private async Task StepAsync(ScanJob job, CancellationToken ct)
    {
        try
        {
            if (job.UploadAllowed == false) { FinishUnscored(job, "NotUploaded"); return; }
            if (!job.Prepared)
            {
                if (!File.Exists(job.Path)) { FinishUnscored(job, "Missing"); return; }
                await PrepareAsync(job, ct);
            }

            await CheckLocallyAsync(job, ct);

            var key = _config.GetApiKeyPlain();
            if (job.Items.Count > 0 && string.IsNullOrWhiteSpace(key)) throw new VtException(VtFailure.NoKey, "no API key");
            var client = new VtClient(key);

            foreach (var item in job.Items.Where(i => i.Result == null && !i.TooLarge))
            {
                if (item.AnalysisId != null)
                {
                    item.Result = await client.PollAsync(item.AnalysisId, item.Hash, ct);
                }
                else
                {
                    item.Result = await client.LookupAsync(item.Hash, ct);
                    if (item.Result == null && !await UploadAsync(client, job, item, ct)) return;
                }
                lock (_lock) SaveQueue();
            }

            Recovered(job);
            if (job.Items.All(i => i.Result != null || i.TooLarge)) { Finish(job); return; }

            var waited = DateTime.UtcNow - (job.UploadedAt ?? DateTime.UtcNow);
            if (waited > GiveUpAfter) { FinishUnscored(job, "Failed"); return; }
            job.Next = DateTime.UtcNow + (waited < PendingNotice ? PollDelay : PollDelay * 6);
            if (waited >= PendingNotice && !job.ToldPending)
            {
                job.ToldPending = true;
                HistoryStore.Upsert(NewEntry(job, "Pending"));
                StillPending?.Invoke(System.IO.Path.GetFileName(job.Path));
                lock (_lock) SaveQueue();
            }
        }
        catch (VtException ex) { Fail(job, ex.Failure, ex.Message); }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { FinishUnscored(job, "Missing"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Fail(job, VtFailure.FileBusy, ex.Message); }
    }

    /// <summary>Works offline and without a key, so it comes before anything that needs VirusTotal. A failure here never blocks the scan.</summary>
    private async Task CheckLocallyAsync(ScanJob job, CancellationToken ct)
    {
        if (job.LocalTried || !_config.LocalRules || !YaraRules.Available || job.Items.Count == 0) return;
        bool zip = job.Items[0].Entry != null;
        var answer = await YaraEngine.AskAsync(new()
        {
            Rules = YaraRules.FilePath, File = job.Path, Entries = zip ? job.Items.Select(i => i.Entry!).ToList() : null
        }, ct);
        job.LocalTried = true;
        if (answer != null && answer.Matches.Count == job.Items.Count)
        {
            job.LocalChecked = answer.Matches.All(m => m != null);
            for (int i = 0; i < job.Items.Count; i++) job.Items[i].LocalRules = answer.Matches[i] ?? new();
            foreach (var i in job.Items.Where(i => i.LocalRules.Count > 0))
                Logger.Log($"{job.Path}{(i.Entry == null ? "" : " > " + i.Entry)} matches {string.Join(", ", i.LocalRules)}");
        }
        lock (_lock) SaveQueue();
    }

    /// <summary>VirusTotal will take a while, or can't be reached: warn now. True if there was something to say.</summary>
    private bool TellLocal(ScanJob job, HistoryEntry entry)
    {
        if (entry.LocalRules.Count == 0) return false;
        if (job.ToldLocal) return true;
        job.ToldLocal = true;
        HistoryStore.Upsert(entry);
        LocalMatch?.Invoke(entry);
        return true;
    }

    /// <summary>False when the job was parked or ended instead of uploaded.</summary>
    private async Task<bool> UploadAsync(VtClient client, ScanJob job, ScanItem item, CancellationToken ct)
    {
        if (item.Length > VtClient.MaxUploadBytes) { item.TooLarge = true; return true; }

        // Anything that can't run may be a private document, and uploads are visible to VirusTotal's customers.
        if (item.Entry == null && !FileTypes.IsRunnable(job.Path))
        {
            if (job.UploadAllowed == null)
            {
                job.Next = DateTime.MaxValue;
                ConsentNeeded?.Invoke(job.Id, System.IO.Path.GetFileName(job.Path));
                return false;
            }
        }

        using var file = new FileStream(job.Path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (TellLocal(job, NewEntry(job, "Pending"))) job.ToldUploading = true;
        if (!job.ToldUploading && !job.Manual)
        {
            job.ToldUploading = true;
            Uploading?.Invoke(System.IO.Path.GetFileName(job.Path));
        }
        Logger.Log($"Uploading {job.Path}{(item.Entry == null ? "" : " > " + item.Entry)} ({item.Length} bytes)");
        try
        {
            if (item.Entry == null)
                item.AnalysisId = await client.UploadAsync(file, item.Length, System.IO.Path.GetFileName(job.Path), ct);
            else
            {
                // Only the program inside is sent, never the rest of the zip, and it is not extracted to disk.
                using var zip = new ZipArchive(file, ZipArchiveMode.Read);
                var entry = zip.Entries.FirstOrDefault(e => e.FullName == item.Entry) ?? throw new FileNotFoundException();
                using var content = entry.Open();
                item.AnalysisId = await client.UploadAsync(content, item.Length, entry.Name, ct);
            }
            job.UploadedAt = DateTime.UtcNow;
        }
        catch (VtException ex) when (ex.Failure == VtFailure.TooLarge
            || (ex.Failure == VtFailure.BadKey && item.Length > VtClient.SimpleUploadBytes))
        {
            // The key just worked for the lookup, so a refusal here is about this size of upload.
            Logger.Log($"{job.Path}: upload refused ({ex.Message})");
            item.TooLarge = true;
        }
        return true;
    }

    private static async Task PrepareAsync(ScanJob job, CancellationToken ct)
    {
        var items = new List<ScanItem>();
        job.Skipped = 0;
        using var file = new FileStream(job.Path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 17, useAsync: true);
        job.FileHash = Convert.ToHexString(await SHA256.HashDataAsync(file, ct)).ToLowerInvariant();

        if (FileTypes.IsZip(job.Path))
        {
            file.Position = 0;
            try { await ReadZipAsync(job, items, file, ct); }
            catch (Exception ex) when (ex is InvalidDataException or NotSupportedException)
            {
                Logger.Log($"Cannot read inside {job.Path}: {ex.Message}");
                job.Skipped++;
            }
        }
        else items.Add(new ScanItem { Hash = job.FileHash, Length = file.Length });
        job.Origin = FileOrigin.Read(job.Path);
        job.Items = items;   // swapped in one go: the queue may be saved by another thread at any time
        job.Prepared = true;
    }

    private static async Task ReadZipAsync(ScanJob job, List<ScanItem> items, Stream file, CancellationToken ct)
    {
        using var zip = new ZipArchive(file, ZipArchiveMode.Read, leaveOpen: true);
        foreach (var entry in zip.Entries.Where(e => e.Name.Length > 0).OrderBy(e => FileTypes.IsScript(e.Name)))
        {
            // Same rule as in folders: deeply nested scripts are a code project, not something to double-click.
            bool deepScript = FileTypes.IsScript(entry.Name) && entry.FullName.Count(c => c is '/' or '\\') > 1;
            bool runnable = FileTypes.IsRunnable(entry.Name) && !deepScript;
            if (!runnable && !FileTypes.IsArchive(entry.Name)) continue;
            if (entry.IsEncrypted) { job.Locked = true; job.Skipped++; continue; }
            if (!runnable || items.Count >= MaxItemsPerZip || entry.Length > VtClient.MaxUploadBytes) { job.Skipped++; continue; }

            using var content = entry.Open();
            var hash = await HashAtMostAsync(content, entry.Length, ct);
            if (hash == null) { job.Skipped++; continue; }   // a zip bomb lying about its size
            if (items.All(i => i.Hash != hash))
                items.Add(new ScanItem { Entry = entry.FullName, Hash = hash, Length = entry.Length });
        }
    }

    private static async Task<string?> HashAtMostAsync(Stream s, long limit, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[1 << 17];
        long total = 0;
        int read;
        while ((read = await s.ReadAsync(buffer, ct)) > 0)
        {
            if ((total += read) > limit) return null;
            hash.AppendData(buffer, 0, read);
        }
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    // ---------- outcomes ----------

    private void Fail(ScanJob job, VtFailure failure, string message)
    {
        Logger.Log($"Not checked, will retry: {job.Path} ({failure}: {message})");
        // Asking again rarely changes a refusal, and each try can mean uploading the whole file.
        if (DateTime.UtcNow - job.FirstSeen > GiveUpAfter || (failure == VtFailure.Refused && job.Attempts >= 2)) { FinishUnscored(job, "Failed"); return; }
        job.Failure = failure;
        job.Next = DateTime.UtcNow + RetryDelays[Math.Min(job.Attempts, RetryDelays.Length - 1)];
        job.Attempts++;
        bool tell = !job.ToldNotChecked;
        job.ToldNotChecked = true;
        if (tell)
        {
            var entry = NewEntry(job, failure == VtFailure.NoKey ? "NoKey" : "Error");
            entry.Failure = failure.ToString();
            HistoryStore.Upsert(entry);
            if (TellLocal(job, entry)) tell = false;   // more useful than "not checked"
        }
        lock (_lock) SaveQueue();
        RefreshState();
        if (tell) NotChecked?.Invoke(System.IO.Path.GetFileName(job.Path), failure);
    }

    /// <summary>VirusTotal answered again: don't leave other jobs waiting out a long retry delay.</summary>
    private void Recovered(ScanJob job)
    {
        bool had = job.Failure != null;
        job.Failure = null;
        job.Attempts = 0;
        if (!had) return;
        lock (_lock)
            foreach (var j in _jobs.Where(j => j.Failure is VtFailure.Offline or VtFailure.BadKey or VtFailure.Server)) j.Next = default;
        RefreshState();
    }

    private static ScanItem? Matched(ScanJob job) => job.Items.FirstOrDefault(i => i.LocalRules.Count > 0);

    private static HistoryEntry NewEntry(ScanJob job, string status) => new()
    {
        LocalChecked = job.LocalChecked, LocalRules = Matched(job)?.LocalRules.ToList() ?? new(), InnerFile = Matched(job)?.Entry ?? "",
        Id = job.Id, Timestamp = DateTime.Now, FileName = System.IO.Path.GetFileName(job.Path), FullPath = job.Path,
        Status = status, FileHash = job.FileHash, Hash = job.Items.FirstOrDefault()?.Hash ?? "",
        Link = job.Items.Count > 0 ? ReportLink(job.Items[0].Hash) : "",
        ItemsInside = job.Items.Count(i => i.Entry != null), ItemsSkipped = job.Skipped, Locked = job.Locked,
        Signature = job.Origin?.Signature ?? SignatureState.Unknown, Publisher = job.Origin?.Publisher ?? "",
        PublisherSince = job.Origin?.PublisherSince, Site = job.Origin?.Site ?? ""
    };

    private static string ReportLink(string hash) => $"https://www.virustotal.com/gui/file/{hash}";

    private void FinishUnscored(ScanJob job, string status)
    {
        // A file that vanished before anyone was told about it (installers clean up after themselves) is not news.
        if (status != "Missing" || job.Manual || job.ToldNotChecked)
        {
            var entry = NewEntry(job, status);
            if (entry.LocalRules.Count > 0 && status != "Missing")   // VirusTotal has nothing to say, the rules on this PC do
            {
                entry.Status = entry.Tier = VerdictTier.Suspicious.ToString();
                entry.ReasonSummary = VerdictClassifier.BuildReason(VerdictTier.Suspicious, Array.Empty<string>(), 0, 0, 0, 0, null, entry.LocalRules.Count);
            }
            HistoryStore.Upsert(entry);
            Remove(job);
            Finished?.Invoke(entry, job.Manual);
        }
        else Remove(job);
    }

    private void Finish(ScanJob job)
    {
        int unchecked_ = job.Skipped + job.Items.Count(i => i.TooLarge || i.Result is { Total: 0 });
        var worst = job.Items.Where(i => i.Result is { Total: > 0 }).Select(i => (Item: i, Tier: VerdictClassifier.WithLocal(VerdictClassifier.Classify(i.Result!).Tier, i.Result!.Hits.Count, i.LocalRules.Count)))
            .OrderByDescending(x => VerdictClassifier.Rank(x.Tier)).ThenByDescending(x => x.Item.Result!.Hits.Count).FirstOrDefault();

        // A match on something VirusTotal could not check outranks a mild verdict on the rest of the zip.
        bool onlyLocal = job.Items.Any(i => i.LocalRules.Count > 0 && i.Result is not { Total: > 0 })
            && (worst.Item == null || VerdictClassifier.Rank(worst.Tier) < VerdictClassifier.Rank(VerdictTier.Suspicious));
        if (worst.Item == null || onlyLocal)
        {
            if (unchecked_ == 0)   // a zip without programs
            {
                if (job.Manual) FinishUnscored(job, "NothingInside"); else Remove(job);
                return;
            }
            FinishUnscored(job, job.Items.Count == 1 && job.Items[0] is { Entry: null, TooLarge: true } ? "TooLarge" : "Incomplete");
            return;
        }

        var (item, tier) = worst;
        var r = item.Result!;
        var entry = NewEntry(job, tier.ToString());
        entry.LocalRules = item.LocalRules.ToList();
        entry.Malicious = r.Malicious; entry.Suspicious = r.Suspicious; entry.Total = r.Total;
        entry.Hash = r.Hash; entry.Link = ReportLink(r.Hash);
        entry.ReasonSummary = VerdictClassifier.BuildReason(tier, r.Hits.Select(h => h.EngineName).ToList(), r.Total, r.Reputation, r.VotesMalicious, r.YaraHits, r.Tags, item.LocalRules.Count);
        entry.Reputation = r.Reputation; entry.VotesMalicious = r.VotesMalicious; entry.VotesHarmless = r.VotesHarmless;
        entry.Tags = r.Tags.ToList(); entry.YaraRuleNames = r.YaraRuleNames.ToList();
        entry.EngineHits = r.Hits.Select(h => new HistoryEngineHit { EngineName = h.EngineName, Result = h.Result }).ToList();
        entry.InnerFile = item.Entry ?? "";
        entry.FirstSubmitted = r.FirstSubmitted; entry.UniqueSources = r.UniqueSources; entry.ThreatName = r.ThreatName;
        // A program inside a zip is never put on disk, so Windows can't check its signature: use VirusTotal's answer.
        if (item.Entry != null && r.Signer.Length > 0) (entry.Signature, entry.Publisher, entry.PublisherSince) = (SignatureState.Valid, r.Signer, r.SignerSince);
        entry.ItemsSkipped = unchecked_;
        // "Clean" would promise too much when part of the zip could not be looked at.
        if (tier == VerdictTier.Clean && unchecked_ > 0) entry.Status = "Incomplete";
        else entry.Tier = tier.ToString();

        entry.Unseen = tier == VerdictTier.Malicious;
        if (tier == VerdictTier.Malicious && _config.QuarantineDangerous)
        {
            try { entry.QuarantineId = Quarantine.Add(job.Path, job.FileHash, entry.Tier, entry.Link).Id; }
            catch (Exception ex)
            {
                entry.QuarantineFailed = true;
                Logger.Log($"Could not quarantine {job.Path}: {ex.Message}");
            }
        }

        Logger.Log($"{job.Path} -> {entry.Status} ({entry.ReasonSummary})");
        HistoryStore.Upsert(entry);
        Remove(job);
        Finished?.Invoke(entry, job.Manual);
    }

    private void Remove(ScanJob job)
    {
        lock (_lock) { _jobs.Remove(job); SaveQueue(); }
        RefreshState();
    }

    private void SaveQueue()
    {
        try { JsonFile.Save(QueuePath, _jobs); } catch (Exception ex) { Logger.Log($"Could not save queue: {ex.Message}"); }
    }

    private void SaveKnown()
    {
        try { JsonFile.Save(KnownPath, _known); } catch (Exception ex) { Logger.Log($"Could not save known files: {ex.Message}"); }
    }

    private void RefreshState()
    {
        lock (_lock)
        {
            int waiting = _jobs.Count(j => j.Failure != null);
            var state = !_config.HasApiKey() ? WatchState.NoKey
                : !_config.WatchFolders.All(Directory.Exists) ? WatchState.FolderMissing
                : _jobs.Any(j => j.Failure == VtFailure.BadKey) ? WatchState.BadKey
                : waiting > 0 ? WatchState.Waiting : WatchState.Active;
            if (state == _state && waiting == _waiting) return;
            _state = state;
            _waiting = waiting;
        }
        StateChanged?.Invoke();
    }

    public void Dispose()
    {
        RestoredFiles.Restored -= OnRestored;
        _stop.Cancel();
        lock (_lock) CloseWatchers();
    }

    public class Scope
    {
        public List<string> Folders = new();
        public string? Folder;   // 1.1 format
        public bool Subfolders;
        public List<string> Extensions = new();
    }

    public class KnownFiles
    {
        public Scope? Scope;
        public Dictionary<string, string> Files = new();
    }
}
