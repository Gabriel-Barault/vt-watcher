using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using VTWatcherApp;

static class Tests
{
    static readonly string Root = Path.Combine(Path.GetTempPath(), "vtwatcher-tests-" + Environment.ProcessId);
    static int _failed, _passed, _case;
    static FakeVt Vt = null!;
    static string Dir = "";
    static readonly ConcurrentQueue<(HistoryEntry E, bool Manual)> Done = new();
    static readonly ConcurrentQueue<(string File, VtFailure Why)> NotChecked = new();
    static readonly ConcurrentQueue<string> Pending = new();

    [STAThread]
    static int Main(string[] args)
    {
        Loc.FixFormats();
        if (args is [YaraEngine.Argument]) { YaraEngine.Serve(); return 0; }   // the app starts itself again as a helper
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Directory.CreateDirectory(Root);
        AppPaths.DataDir = Path.Combine(Root, "data");
        ScanService.SettleDelay = TimeSpan.FromMilliseconds(100);
        ScanService.PollDelay = TimeSpan.FromMilliseconds(150);
        ScanService.PendingNotice = TimeSpan.FromMilliseconds(1200);
        ScanService.FolderCheckEvery = TimeSpan.FromMilliseconds(300);
        ScanService.RetryDelays = new[] { TimeSpan.FromMilliseconds(500) };
        Vt = new FakeVt();
        VtClient.ApiBase = Vt.Url;
        try
        {
            RateLimit();
            RateLimiter.MaxPerWindow = 100000;
            foreach (var t in new Action[] { Baseline, NewFile, RenamedDownload, Refused, MovedFolder, CatchUp, Offline, BadKeyAndQuota, NoKey, SlowScan,
                RestartKeepsQueue, FreshReportWithoutResults, NoEngineResult, FolderMissing, NewTypesDontUploadOldFiles, Scripts, Zips, LockedZip,
                Large, TooLarge, Consent, QuarantineOff, QuarantineOn, QuarantineLocked, QuarantineChanged, Upgrade, Updates, KeyCheck, StillChecking, Unseen, Vendors, TwoFolders, DriveComesBack, KnownFrom11, Origins, Background, Advices, Disguised, RuleNames, RuleVerdicts, RuleScans, RulesDownload,
                Glances /* from here on: a control on this thread makes .Wait() on async code hang */, FrenchKeyboard }) Run(t);
            if (args.Length > 0) Screens(args[0]);
        }
        finally { try { Directory.Delete(Root, true); } catch { } }
        Console.WriteLine($"{_passed} checks passed, {_failed} failed");
        return _failed;
    }

    static void Run(Action test)
    {
        _case++;
        AppPaths.DataDir = Path.Combine(Root, "data" + _case);
        Dir = Path.Combine(Root, "watch" + _case);
        Directory.CreateDirectory(Dir);
        Done.Clear(); NotChecked.Clear(); Pending.Clear(); Vt.Reset();
        Console.WriteLine(test.Method.Name);
        try { test(); } catch (Exception ex) { Check(false, "threw " + ex); }
    }

    static void Check(bool ok, string what)
    {
        if (ok) _passed++; else { _failed++; Console.WriteLine("  FAIL " + what); }
    }

    static bool Wait(Func<bool> f, int ms = 6000)
    {
        for (var end = DateTime.UtcNow.AddMilliseconds(ms); DateTime.UtcNow < end; Thread.Sleep(20)) if (f()) return true;
        return f();
    }

    static AppConfig Cfg(string key = "k")
    {
        var c = new AppConfig { WatchFolders = new() { Dir }, ConfigVersion = 2 };
        c.SetApiKeyPlain(key);
        return c;
    }

    static ScanService Go(AppConfig? c = null, bool settle = true)
    {
        var s = new ScanService(c ?? Cfg());
        s.Finished += (e, m) => Done.Enqueue((e, m));
        s.NotChecked += (f, w) => NotChecked.Enqueue((f, w));
        s.StillPending += Pending.Enqueue;
        s.Start();
        if (settle) { Wait(() => File.Exists(AppPaths.File("known.json"))); Thread.Sleep(100); }
        return s;
    }

    static string Put(string name, string content)
    {
        var p = Path.Combine(Dir, name);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, content);
        return p;
    }
    static string Sha(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
    static string Zip(string name, params (string Name, string Content)[] files)
    {
        var tmp = Path.Combine(Root, Guid.NewGuid() + ".tmp");
        using (var z = ZipFile.Open(tmp, ZipArchiveMode.Create))
            foreach (var (n, c) in files) { using var w = new StreamWriter(z.CreateEntry(n).Open()); w.Write(c); }
        var p = Path.Combine(Dir, name);
        File.Move(tmp, p);
        return p;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern IntPtr SendMessage(IntPtr window, int message, IntPtr w, IntPtr l);

    /// <summary>Windows tells a window that the keyboard language changed. 1.6.0 showed an error for any language.</summary>
    static void FrenchKeyboard()
    {
        Exception? error = null;
        ThreadExceptionEventHandler caught = (s, e) => error ??= e.Exception;
        Application.ThreadException += caught;
        try
        {
            using var form = new ResultForm(SystemIcons.Application, new HistoryEntry { FileName = "a.exe" }, _ => { }, () => { });
            InputLanguage? seen = null;
            form.InputLanguageChanged += (s, e) => seen = e.InputLanguage;
            foreach (var layout in new[] { 0x040C040C, 0x08130813, 0x04090409 })   // French, Dutch (Belgium), English
            {
                error = null;
                SendMessage(form.Handle, 0x0051 /* WM_INPUTLANGCHANGE */, IntPtr.Zero, (IntPtr)layout);
                Check(error == null, $"keyboard {layout:X8}: {error?.Message}\n{error?.StackTrace}");
            }
            Check(seen != null, "the window got the message");
        }
        finally { Application.ThreadException -= caught; }
        Check(1.5.ToString() == "1.5" && Task.Run(() => 1.5.ToString()).Result == "1.5", "number format does not depend on the PC");
    }

    static void RateLimit()
    {
        RateLimiter.MaxPerWindow = 4; RateLimiter.Window = TimeSpan.FromMilliseconds(600);
        var t = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; i < 9; i++) RateLimiter.WaitAsync(default).Wait();
        Check(t.ElapsedMilliseconds >= 1150, $"9 requests at 4 per window need 2 windows, took {t.ElapsedMilliseconds}");
    }

    static void Baseline()
    {
        Put("old.exe", "old");
        using var s = Go();
        Thread.Sleep(600);
        Check(Done.IsEmpty && Vt.Requests == 0, "files present before the first start are left alone");
    }

    static void NewFile()
    {
        Vt.Known[Sha("hello")] = (0, 70);
        using var s = Go();
        Put("a.exe", "hello");
        Check(Wait(() => Done.Count == 1), "scanned");
        Check(Done.First().E.ResolvedTier == VerdictTier.Clean && Done.First().E.FullPath.EndsWith("a.exe"), "clean with path");
        Thread.Sleep(400);
        Check(Done.Count == 1 && Vt.Uploads.IsEmpty, "once, without upload");
    }

    static void RenamedDownload()
    {
        Vt.Known[Sha("dl")] = (0, 70);
        using var s = Go();
        File.WriteAllText(Path.Combine(Dir, "b.exe"), "");   // Firefox reserves the name with an empty file
        var part = Put("x.crdownload", "dl");
        Thread.Sleep(500);
        Check(Done.IsEmpty, "nothing scanned while downloading");
        File.Move(part, Path.Combine(Dir, "b.exe"), true);
        Check(Wait(() => Done.Count == 1) && Done.First().E.FileName == "b.exe", "scanned after the rename");
    }

    static void Refused()
    {
        Vt.Force = 400;
        using var s = Go();
        Put("r.exe", "refused");
        Check(Wait(() => Done.Count == 1) && Done.First().E.Status == "Failed", "a refused file ends as NOT CHECKED");
        int n = Vt.Requests; Thread.Sleep(1200);
        Check(n == 3 && Vt.Requests == n, "after 3 tries, not forever");
    }

    static void MovedFolder()
    {
        Vt.Known[Sha("in")] = (0, 70);
        using var s = Go();
        var outside = Path.Combine(Root, "outside" + _case);
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "in.exe"), "in");
        Directory.Move(outside, Path.Combine(Dir, "sub"));
        Check(Wait(() => Done.Count == 1), "program in a folder moved in is scanned");
    }

    static void CatchUp()
    {
        using (Go()) { }
        Vt.Known[Sha("while closed")] = (0, 70);
        Put("c.exe", "while closed");
        using var s = Go();
        Check(Wait(() => Done.Count == 1) && Done.First().E.FileName == "c.exe", "file that arrived while closed is scanned at start");
    }

    static void Offline()
    {
        Vt.Known[Sha("off")] = (0, 70);
        VtClient.ApiBase = "http://localhost:9";   // nothing listens here
        try
        {
            using var s = Go();
            Put("d.exe", "off");
            Check(Wait(() => NotChecked.Count == 1, 15000) && NotChecked.First().Why == VtFailure.Offline, "told NOT CHECKED: offline");
            Check(HistoryStore.Load().Single().Status == "Error" && s.Status.State == WatchState.Waiting, "in history and status");
            VtClient.ApiBase = Vt.Url;
            Check(Wait(() => Done.Count == 1, 15000), "scanned when back online");
            Check(HistoryStore.Load().Single().ResolvedTier == VerdictTier.Clean, "history entry replaced, not duplicated");
            Check(NotChecked.Count == 1 && Wait(() => s.Status.State == WatchState.Active), "told once, status active again");
        }
        finally { VtClient.ApiBase = Vt.Url; }
    }

    static void BadKeyAndQuota()
    {
        Vt.Known[Sha("bk")] = (0, 70);
        Vt.Force = 401;
        using var s = Go();
        Put("e.exe", "bk");
        Check(Wait(() => NotChecked.Count == 1) && NotChecked.First().Why == VtFailure.BadKey, "bad key reported");
        Check(Wait(() => s.Status.State == WatchState.BadKey), "status says key rejected");
        Vt.Force = 0;
        Check(Wait(() => Done.Count == 1), "recovers");
        Vt.Known[Sha("q")] = (0, 70);
        Vt.Force = 429;
        Put("q.exe", "q");
        Check(Wait(() => NotChecked.Count == 2) && NotChecked.Last().Why == VtFailure.Quota, "quota reported");
        Vt.Force = 0;
        Check(Wait(() => Done.Count == 2), "recovers after quota");
    }

    static void NoKey()
    {
        Vt.Known[Sha("nk")] = (0, 70);
        using var s = Go(Cfg(""));
        Put("f.exe", "nk");
        Check(Wait(() => NotChecked.Count == 1) && NotChecked.First().Why == VtFailure.NoKey && Vt.Requests == 0, "no key: reported, nothing sent");
        s.UpdateConfig(Cfg());
        Check(Wait(() => Done.Count == 1), "scanned once a key is saved");
    }

    static void SlowScan()
    {
        Vt.PollsUntilDone = 1000;
        using var s = Go();
        Put("g.exe", "slow");
        Check(Wait(() => Pending.Count == 1), "told it is pending");
        Check(HistoryStore.Load().Single().Status == "Pending", "pending in history");
        Vt.PollsUntilDone = 0;
        Check(Wait(() => Done.Count == 1) && HistoryStore.Load().Single().ResolvedTier == VerdictTier.Clean, "result arrives later by itself");
        Check(Vt.Uploads.Count == 1, "uploaded once");
    }

    static void RestartKeepsQueue()
    {
        Vt.PollsUntilDone = 1000;
        using (Go()) { Put("h.exe", "restart"); Wait(() => Vt.Uploads.Count == 1); Thread.Sleep(300); }
        Thread.Sleep(300);
        Vt.PollsUntilDone = 0;
        using var s = Go();
        Check(Wait(() => Done.Count == 1), "finishes after a restart");
        Check(Vt.Uploads.Count == 1, "without uploading again");
    }

    static void FreshReportWithoutResults()
    {
        Vt.Known[Sha("fresh")] = (0, 0);   // known hash, engines not finished
        using var s = Go();
        Put("i.exe", "fresh");
        Check(Wait(() => Done.Count == 1) && Vt.Uploads.Count == 1 && Done.First().E.Total == 70, "an empty report is not a clean verdict");
    }

    static void NoEngineResult()
    {
        Vt.AnalysisTotal = 0;
        using var s = Go();
        Put("j.exe", "nobody can read this");
        Check(Wait(() => Done.Count == 1) && Done.First().E.Status == "Incomplete", "0 engines: not reported as clean");
    }

    static void FolderMissing()
    {
        Directory.Delete(Dir);
        using var s = Go(settle: false);
        Check(Wait(() => s.Status.State == WatchState.FolderMissing), "missing folder shows in the status");
        Directory.CreateDirectory(Dir);
        Check(Wait(() => s.Status.State == WatchState.Active), "resumes when the folder is back");
        Thread.Sleep(500);
        Vt.Known[Sha("back")] = (0, 70);
        Put("k.exe", "back");
        Check(Wait(() => Done.Count == 1), "and scans again");
    }

    static void NewTypesDontUploadOldFiles()
    {
        var c = Cfg(); c.Extensions = new() { ".exe" };
        using (Go(c)) { Put("old.iso", "iso"); Thread.Sleep(300); }
        using var s = Go();
        Thread.Sleep(600);
        Check(Vt.Requests == 0, "turning on .iso leaves existing .iso files alone");
    }

    static void Scripts()
    {
        Vt.Known[Sha("s1")] = (0, 60);
        using var s = Go();
        Put(@"proj\index.js", "private code");
        Put("run.bat", "s1");
        Check(Wait(() => Done.Count == 1), "script in the folder is scanned");
        Thread.Sleep(500);
        Check(Done.Count == 1 && Vt.Uploads.IsEmpty, "script in a subfolder is not uploaded");
    }

    static void Zips()
    {
        Vt.Known[Sha("good")] = (0, 70); Vt.Known[Sha("evil")] = (40, 70);
        using var s = Go();
        Zip("docs.zip", ("letter.pdf", "private"));
        Zip("mix.zip", ("letter.pdf", "private"), ("good.exe", "good"), ("sub/evil.exe", "evil"), ("a/b/c.js", "code"));
        Check(Wait(() => Done.Count == 1), "zip scanned");
        var e = Done.First().E;
        Check(e.ResolvedTier == VerdictTier.Malicious && e.InnerFile == "sub/evil.exe" && e.ItemsInside == 2, "worst program decides");
        Zip("new.zip", ("letter.pdf", "private"), ("unknown.exe", "never seen"));
        Check(Wait(() => Done.Count == 2) && Vt.Uploads.Single() == Sha("never seen"), "only the unknown program is uploaded, not the zip");
        Zip("nested.zip", ("good.exe", "good"), ("more.rar", "x"));
        Check(Wait(() => Done.Count == 3) && Done.Last().E.Status == "Incomplete", "clean + unreadable archive = partly checked");
        File.WriteAllText(Path.Combine(Dir, "broken.zip"), "not a zip");
        Check(Wait(() => Done.Count == 4) && Done.Last().E.Status == "Incomplete", "broken zip is not called clean");
        Check(HistoryStore.Load().All(x => x.FileName != "docs.zip"), "zip without programs stays quiet");
    }

    static void LockedZip()
    {
        using var s = Go();
        var p = Zip("tmp.dat", ("evil.exe", "zzz"));
        var b = File.ReadAllBytes(p);   // set the "encrypted" flag in the local and central headers
        for (int i = 0; i < b.Length - 4; i++)
            if (b[i] == 'P' && b[i + 1] == 'K' && (b[i + 2], b[i + 3]) is (3, 4)) b[i + 6] |= 1;
            else if (b[i] == 'P' && b[i + 1] == 'K' && (b[i + 2], b[i + 3]) is (1, 2)) b[i + 8] |= 1;
        File.WriteAllBytes(Path.Combine(Dir, "locked.zip"), b);
        Check(Wait(() => Done.Count == 1) && Done.First().E is { Locked: true, Status: "Incomplete" }, "password-protected zip is reported");
    }

    static void Large()
    {
        using var s = Go();
        var data = new byte[33 * 1024 * 1024];
        Random.Shared.NextBytes(data);
        File.WriteAllBytes(Path.Combine(Dir, "big.exe"), data);
        Check(Wait(() => Done.Count == 1, 20000), "33 MB file scanned");
        Check(Vt.BigUploads == 1 && Vt.Uploads.Single() == Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant(), "through the large-file route, intact");
    }

    static void TooLarge()
    {
        using var s = Go();
        using (var f = File.Create(Path.Combine(Dir, "huge.iso"))) f.SetLength(651L * 1024 * 1024);
        Check(Wait(() => Done.Count == 1, 30000) && Done.First().E.Status == "TooLarge" && Vt.Uploads.IsEmpty, "over 650 MB is reported, not sent");
    }

    static void Consent()
    {
        using var s = Go();
        string? asked = null;
        s.ConsentNeeded += (id, f) => asked = id;
        s.ScanNow(Put("letter.docx", "private"));
        Check(Wait(() => asked != null) && Vt.Uploads.IsEmpty, "asks before uploading a document");
        int sent = Vt.Requests;
        s.AnswerConsent(asked!, false);
        Check(Wait(() => Done.Count == 1) && Done.First().E.Status == "NotUploaded" && Vt.Uploads.IsEmpty, "no means no upload");
        Check(Vt.Requests == sent, "and no further request");
        asked = null;
        s.ScanNow(Put("other.docx", "fine"));
        Wait(() => asked != null);
        s.AnswerConsent(asked!, true);
        Check(Wait(() => Done.Count == 2) && Vt.Uploads.Count == 1, "yes uploads and scans");
    }

    static void QuarantineOff()
    {
        Check(!new AppConfig().QuarantineDangerous, "off by default");
        Vt.Known[Sha("bad")] = (40, 70);
        using var s = Go();
        var p = Put("bad.exe", "bad");
        Check(Wait(() => Done.Count == 1) && File.Exists(p) && Quarantine.Load().Count == 0, "file left where it is");
    }

    static void QuarantineOn()
    {
        Vt.Known[Sha("bad")] = (40, 70); Vt.Known[Sha("meh")] = (2, 70);
        var c = Cfg(); c.QuarantineDangerous = true;
        using var s = Go(c);
        var meh = Put("meh.exe", "meh");
        var p = Path.Combine(Dir, "bad.exe");
        File.WriteAllText(Path.Combine(Root, "t"), "bad");
        File.WriteAllText(Path.Combine(Root, "t") + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3");
        File.Move(Path.Combine(Root, "t"), p);
        Check(Wait(() => Done.Count == 2) && !File.Exists(p) && File.Exists(meh), "only the DANGER file is moved");
        var item = Quarantine.Load().Single();
        var stored = Directory.GetFiles(AppPaths.File("Quarantine"), "*.vtq").Single();
        Check(File.ReadAllText(stored) != "bad" && !stored.EndsWith(".exe"), "stored scrambled");
        Check(HistoryStore.Load().Any(h => h.QuarantineId == item.Id), "history knows");
        Quarantine.Restore(item.Id);
        Check(File.ReadAllText(p) == "bad" && File.ReadAllText(p + ":Zone.Identifier").Contains("ZoneId=3"), "restored intact with its internet mark");
        Thread.Sleep(900);
        Check(File.Exists(p) && Done.Count == 2 && Quarantine.Load().Count == 0, "restored file is not quarantined again");
        var again = Quarantine.Add(p, Sha("bad"), "Malicious", "");
        Put("bad.exe", "something else");
        Check(Quarantine.Restore(again.Id).EndsWith("bad (1).exe"), "restore never overwrites");
        Quarantine.Delete(Quarantine.Add(Path.Combine(Dir, "bad (1).exe"), Sha("bad"), "Malicious", "").Id);
        Check(Directory.GetFiles(AppPaths.File("Quarantine")).Length == 0, "delete leaves nothing behind");
    }

    static void QuarantineLocked()
    {
        Vt.Known[Sha("bad")] = (40, 70);
        var c = Cfg(); c.QuarantineDangerous = true;
        using var s = Go(c);
        var p = Put("bad.exe", "bad");
        using (new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read))
            Check(Wait(() => Done.Count == 1) && Done.First().E.QuarantineFailed && File.Exists(p), "file in use: failure is reported");
        Check(Quarantine.Load().Count == 0, "no half-finished quarantine entry");
    }

    static void QuarantineChanged()
    {
        var p = Put("x.txt", "new content");
        bool threw = false;
        try { Quarantine.Add(p, Sha("old content"), "Malicious", ""); } catch (IOException) { threw = true; }
        Check(threw && File.Exists(p) && Quarantine.Load().Count == 0, "a file that changed since the scan is not taken");
    }

    static void Upgrade()
    {
        Directory.CreateDirectory(AppPaths.DataDir);
        File.WriteAllText(AppPaths.File("config.json"), "{\"ApiKeyEncrypted\":\"abc\",\"WatchFolder\":\"C:\\\\X\",\"Extensions\":[\".exe\"],\"ThemeMode\":\"Dark\"}");
        File.WriteAllText(AppPaths.File("history.json"), "[{\"FileName\":\"o.exe\",\"Status\":\"Clean\",\"Total\":70}]");
        var c = AppConfig.Load();
        Check(c is { ApiKeyEncrypted: "abc", StartWithWindows: true, ThemeMode: ThemeMode.Dark, QuarantineDangerous: false } && c.Extensions.Contains(".zip"), "1.0 settings kept, new types on");
        Check(c.WatchFolders.Single() == @"C:\X", "1.0 folder carried over");
        Check(HistoryStore.Load().Single().VerdictText.Contains("0/70"), "1.0 history readable");
        c.Extensions = new() { ".exe" }; c.Save();
        Check(AppConfig.Load().Extensions.Count == 1, "later choices are respected");
    }

    static void Updates()
    {
        UpdateChecker.ApiBase = Vt.Url; UpdateChecker.Current = new Version(1, 1, 0, 0);
        UpdateChecker.Repo = "";
        Check(UpdateChecker.CheckAsync().Result == null && Vt.Requests == 0, "off without a repository");
        UpdateChecker.Repo = "me/app";
        Vt.Release = ("v1.1.0", "https://github.com/me/app/releases/tag/v1.1.0");
        Check(UpdateChecker.CheckAsync().Result == null, "same version: nothing");
        Vt.Release = ("v1.2", "https://github.com/me/app/releases/tag/v1.2");
        Check(UpdateChecker.CheckAsync().Result?.Version == new Version(1, 2, 0), "newer version found");
        Vt.Release = ("v9.0", "https://evil.example/x");
        bool refused = false;
        try { UpdateChecker.CheckAsync().Wait(); } catch (AggregateException) { refused = true; }
        Check(refused, "foreign download page refused");

        // Download: only a signed, matching, newer installer gets through.
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var q = ec.ExportParameters(false).Q;
        var realKeys = UpdateChecker.PublicKeys;
        Check(realKeys.Length == 2 && realKeys.Distinct().Count() == 2 && realKeys.All(k => Convert.FromBase64String(k).Length == 64), "both real public keys present");
        UpdateChecker.SiteBase = Vt.Url;
        var setup = Encoding.UTF8.GetBytes("installer 1.2"); var sha = Convert.ToHexString(SHA256.HashData(setup)).ToLowerInvariant();
        string Manifest(string version, string hash) => System.Text.Json.JsonSerializer.Serialize(new
            { version, sha256 = hash, signature = Convert.ToBase64String(ec.SignData(Encoding.UTF8.GetBytes(UpdateChecker.SignedText(version, hash)), HashAlgorithmName.SHA256)) });
        Vt.Release = ("v1.2.0", Vt.Url + "/me/app/releases/tag/v1.2.0");
        Vt.Files["/me/app/setup"] = setup;
        string? Try(string manifest)
        {
            Vt.Files["/me/app/manifest"] = Encoding.UTF8.GetBytes(manifest);
            var u = UpdateChecker.CheckAsync().Result!;
            try { return UpdateChecker.DownloadAsync(u, null, default).Result; } catch (AggregateException) { return null; }
        }
        Check(Try(Manifest("1.2.0", sha)) == null, "signed with another key: refused");
        UpdateChecker.PublicKeys = new[] { realKeys[0], Convert.ToBase64String(q.X!.Concat(q.Y!).ToArray()) };   // as if signed with the backup
        var ok = Try(Manifest("1.2.0", sha));
        Check(ok != null && File.ReadAllBytes(ok).SequenceEqual(setup), "genuine update downloaded");
        UpdateChecker.CleanUp();
        Check(!File.Exists(ok), "installer cleaned up");
        Check(Try(Manifest("1.1.5", sha)) == null, "older signed version passed off as new: refused");
        Check(Try(Manifest("1.2.0", sha).Replace(sha, Sha("other"))) == null, "edited manifest: refused");
        Vt.Files["/me/app/setup"] = Encoding.UTF8.GetBytes("evil installer");
        Check(Try(Manifest("1.2.0", sha)) == null && Directory.GetFiles(AppPaths.File("updates")).Length == 0, "swapped installer: refused and deleted");
        UpdateChecker.PublicKeys = realKeys; UpdateChecker.SiteBase = "https://github.com";
        UpdateChecker.Repo = "";
    }

    static void KeyCheck()
    {
        Check(new VtClient("k").CheckKeyAsync().Result == true, "good key accepted");
        Vt.Force = 401; Check(new VtClient("k").CheckKeyAsync().Result == false, "bad key rejected");
        Vt.Force = 429; Check(new VtClient("k").CheckKeyAsync().Result == null, "over quota is not called a bad key");
        VtClient.ApiBase = "http://localhost:9";
        try { Check(new VtClient("k").CheckKeyAsync().Result == null, "offline is not called a bad key"); } finally { VtClient.ApiBase = Vt.Url; }
    }

    static void StillChecking()
    {
        Vt.Known[Sha("known")] = (0, 70);
        using var s = Go();
        var told = new ConcurrentQueue<string>();
        s.Uploading += told.Enqueue;
        Put("known.exe", "known"); Put("unknown.exe", "unknown");
        Check(Wait(() => Done.Count == 2) && told.SequenceEqual(new[] { "unknown.exe" }), "told to wait only for the unknown file, once");
    }

    static void Unseen()
    {
        Vt.Known[Sha("bad")] = (40, 70); Vt.Known[Sha("ok")] = (0, 70);
        using var s = Go();
        Put("ok.exe", "ok");
        Check(Wait(() => Done.Count == 1) && !HistoryStore.HasUnseen(), "a clean file raises no alert");
        Put("bad.exe", "bad");
        Check(Wait(() => Done.Count == 2) && HistoryStore.HasUnseen(), "DANGER stays marked until seen");
        HistoryStore.MarkSeen();
        Check(!HistoryStore.HasUnseen() && HistoryStore.Load().Count == 2, "seen");
    }

    static void Vendors()
    {
        ScanResult R(params string[] engines) => new() { Total = 70, Hits = engines.Select(e => new EngineHit { EngineName = e, Category = "malicious" }).ToList() };
        Check(VerdictClassifier.Classify(R("McAfeeD")).Tier == VerdictTier.Suspicious, "McAfeeD counts as a major vendor");
        Check(VerdictClassifier.Classify(R("Bkav")).Tier == VerdictTier.LowConfidence, "a minor engine alone does not");
    }

    static void TwoFolders()
    {
        var second = Path.Combine(Root, "second"); Directory.CreateDirectory(second);
        using (Go()) { }
        File.WriteAllText(Path.Combine(second, "old.exe"), "old"); Put("new.exe", "one"); 
        Vt.Known[Sha("one")] = Vt.Known[Sha("two")] = (0, 70);
        var c = Cfg(); c.WatchFolders.Add(second);
        using var s = Go(c);
        Check(Wait(() => Done.Count == 1) && Done.First().E.FileName == "new.exe", "adding a folder still catches up on the first");
        File.WriteAllText(Path.Combine(second, "two.exe"), "two");
        Check(Wait(() => Done.Count == 2) && Done.Last().E.FullPath.StartsWith(second), "second folder is watched");
        Check(HistoryStore.Load().All(e => e.FileName != "old.exe") && Vt.Uploads.IsEmpty, "its old files are left alone");
    }

    static void DriveComesBack()
    {
        var usb = Path.Combine(Root, "usb"); var away = Path.Combine(Root, "usb-away");
        Directory.CreateDirectory(usb);
        File.WriteAllText(Path.Combine(usb, "old.exe"), "old");
        var c = Cfg(); c.WatchFolders.Add(usb);
        using (Go(c)) { }
        Directory.Move(usb, away);
        var never = Path.Combine(Root, "never"); c.WatchFolders.Add(never);
        Vt.Known[Sha("still")] = (0, 70);
        using var s = Go(c, settle: false);
        Check(Wait(() => s.Status.State == WatchState.FolderMissing), "missing folder reported");
        Thread.Sleep(500);
        Put("a.exe", "still");
        Check(Wait(() => Done.Count == 1), "the other folder is still watched");
        Directory.Move(away, usb);
        var filled = never + "-tmp"; Directory.CreateDirectory(filled); File.WriteAllText(Path.Combine(filled, "x.exe"), "x"); Directory.Move(filled, never);
        Check(Wait(() => s.Status.State == WatchState.Active), "active again");
        Thread.Sleep(900);
        Check(Done.Count == 1 && Vt.Uploads.IsEmpty, "files on a returning or first-seen drive are not taken for downloads");
    }

    static void KnownFrom11()
    {
        Put("k.exe", "k");
        Directory.CreateDirectory(AppPaths.DataDir);
        var i = new FileInfo(Path.Combine(Dir, "k.exe"));
        File.WriteAllText(AppPaths.File("known.json"), System.Text.Json.JsonSerializer.Serialize(new
        {
            Scope = new { Folder = Dir, Subfolders = true, Extensions = FileTypes.Defaults() },
            Files = new Dictionary<string, string> { [i.FullName] = $"{i.Length}|{i.LastWriteTimeUtc.Ticks}" }
        }));
        Vt.Known[Sha("during update")] = (0, 70);
        Put("n.exe", "during update");
        using var s = Go();
        Check(Wait(() => Done.Count == 1) && Done.First().E.FileName == "n.exe", "1.1 list of known files still works");
        Thread.Sleep(300);
        Check(Done.Count == 1, "without rescanning");
    }

    static void Origins()
    {
        var signed = Environment.ProcessPath is { } p && FileOrigin.Read(p).Signature == SignatureState.Valid ? p : Path.Combine(Environment.GetEnvironmentVariable("DOTNET_ROOT") ?? @"C:\Program Files\dotnet", "dotnet.exe");
        var o = FileOrigin.Read(signed);
        Check(o.Signature == SignatureState.Valid && (o.Publisher is ".NET" or "Microsoft Corporation") && o.PublisherSince < DateTime.Now, $"valid signature read: {o}");
        var bytes = File.ReadAllBytes(signed); bytes[bytes.Length / 2] ^= 0xFF;
        var changed = Path.Combine(Dir, "changed.exe"); File.WriteAllBytes(changed, bytes);
        Check(FileOrigin.Read(changed).Signature == SignatureState.Invalid, "a changed signed file is invalid");
        Check(FileOrigin.Read(Put("plain.exe", "MZ nothing")).Signature == SignatureState.None, "unsigned");
        Check(FileOrigin.Read(Put("a.zip", "x")).Signature == SignatureState.Unknown, "a zip can't be signed: says nothing");
        string Site(string zone) { var f = Put("site.exe", "x"); File.WriteAllText(f + ":Zone.Identifier", zone); return FileOrigin.Read(f).Site; }
        Check(Site("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://github.com/a/b\r\nHostUrl=https://files.example.com/x?token=secret") == "github.com (files.example.com)", "page and file host, no address");
        Check(Site("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://user:pw@ex.org/x?token=secret") == "ex.org", "host only");
        Check(Site("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://\u0440aypal.com/x").StartsWith("xn--"), "look-alike letters are exposed");
        Check(Site("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet") == "", "no site");
    }

    static void Background()
    {
        Vt.Extra = "\"first_submission_date\":1700000000,\"unique_sources\":77,\"popular_threat_classification\":{\"suggested_threat_label\":\"trojan.x/y\"},"
            + "\"signature_info\":{\"verified\":\"Signed\",\"signers\":\"Acme Ltd; Some CA\",\"signers details\":[{\"valid from\":\"02:36 PM 12/18/2025\"}]},";
        Vt.Known[Sha("inner")] = (2, 70);
        using var s = Go();
        Zip("z.zip", ("tool.exe", "inner"));
        Check(Wait(() => Done.Count == 1), "scanned");
        var e = HistoryStore.Load().Single();
        Check(e is { UniqueSources: 77, ThreatName: "trojan.x/y", Signature: SignatureState.Valid, Publisher: "Acme Ltd" } && e.FirstSubmitted?.Year == 2023 && e.PublisherSince == new DateTime(2025, 12, 18, 14, 36, 0), "background stored, inner program's signer from VirusTotal");
        Vt.Extra = "\"first_submission_date\":\"soon\",\"unique_sources\":null,\"signature_info\":[],";
        Vt.Known[Sha("odd")] = (0, 70);
        Put("odd.exe", "odd");
        Check(Wait(() => Done.Count == 2) && Done.Last().E.ResolvedTier == VerdictTier.Clean, "odd data never breaks a scan");
    }

    static HistoryEntry Case(VerdictTier tier, int days, int sources, SignatureState sig, int certDays, params string[] engines) => new()
    {
        Id = "c", Timestamp = DateTime.Now, FileName = "app.exe", Status = tier.ToString(), Tier = tier.ToString(), Total = 70, Malicious = engines.Length,
        FirstSubmitted = DateTime.UtcNow.AddDays(-days), UniqueSources = sources, Signature = sig, Publisher = sig == SignatureState.Valid ? "Acme" : "",
        PublisherSince = sig == SignatureState.Valid ? DateTime.Now.AddDays(-certDays) : null, EngineHits = engines.Select(n => new HistoryEngineHit { EngineName = n }).ToList()
    };

    static void Advices()
    {
        const SignatureState yes = SignatureState.Valid, no = SignatureState.None, broken = SignatureState.Invalid;
        const VerdictTier C = VerdictTier.Clean, L = VerdictTier.LowConfidence, S = VerdictTier.Suspicious, M = VerdictTier.Malicious;
        void Is(ToastKind kind, HistoryEntry e, string what) { var a = Advice.For(e); Check(a.Kind == kind && a.Reasons.Count > 0, $"{what}: got {a.Kind} '{a.Headline}'"); }
        Is(ToastKind.Malicious, Case(M, 900, 9000, yes, 900, "Microsoft", "Kaspersky"), "DANGER stays DANGER, however well known and signed");
        Is(ToastKind.LowConfidence, Case(S, 400, 900, yes, 400, "A", "B", "C", "D"), "old, common, signed, small engines only: probably false");
        Is(ToastKind.Suspicious, Case(S, 8, 751, yes, 8), "new program signed with a new certificate");   // seen for real
        Is(ToastKind.Suspicious, Case(S, 400, 900, yes, 8, "A", "B", "C", "D"), "a new certificate alone removes the benefit of the doubt");
        Is(ToastKind.Suspicious, Case(S, 400, 900, no, 0, "A", "B", "C", "D"), "unsigned");
        Is(ToastKind.Suspicious, Case(S, 400, 900, yes, 400, "Microsoft"), "one major engine is enough for doubt");
        Is(ToastKind.LowConfidence, Case(L, 400, 900, no, 0, "A"), "one small engine");
        Is(ToastKind.Suspicious, Case(L, 1, 1, no, 0, "A"), "one small engine, brand new, seen once");
        Is(ToastKind.Suspicious, Case(L, 400, 900, broken, 0, "A"), "broken signature");
        Is(ToastKind.Clean, Case(C, 400, 900, no, 0), "clean and known");
        Is(ToastKind.Clean, Case(C, 4, 214, no, 0), "clean, recent but common");
        Is(ToastKind.LowConfidence, Case(C, 0, 1, no, 0), "clean but never seen before");
        Is(ToastKind.Suspicious, Case(C, 400, 900, broken, 0), "clean with a broken signature");
        foreach (var lang in new[] { AppLanguage.French, AppLanguage.English })
        {
            Loc.SetMode(lang);
            foreach (var status in new[] { "Clean", "Malicious", "TooLarge", "Pending", "NoKey", "Error", "Failed", "Incomplete", "NothingInside", "NotUploaded", "Missing", "", "odd" })
            {
                var a = Advice.For(new HistoryEntry { FileName = "x", Status = status, Total = 70 });
                Check(a.Headline.Length > 0 && a.Action.Length > 0 && a.Kind != ToastKind.Clean == (status != "Clean"), $"{lang} '{status}' explained, never as clean");
            }
        }
    }

    static void Disguised()
    {
        Check(Advice.IsDisguised("invoice.pdf.exe") && Advice.IsDisguised("photo.jpg   .scr") && Advice.IsDisguised("invoice\u202Efdp.exe"), "disguised names");
        Check(!Advice.IsDisguised("setup-1.2.exe") && !Advice.IsDisguised("report.pdf") && !Advice.IsDisguised("report.pdf.lnk") && !Advice.IsDisguised("a.min.js"), "normal names");
        var e = Case(VerdictTier.Suspicious, 400, 900, SignatureState.Valid, 400, "A", "B", "C", "D"); e.FileName = "invoice.pdf.exe";
        Check(Advice.For(e).Kind == ToastKind.Suspicious && Advice.For(e).Reasons[0].Sign == Sign.Bad, "a disguise removes the benefit of the doubt");
        e = Case(VerdictTier.Clean, 400, 900, SignatureState.None, 0); e.FileName = "x.zip"; e.InnerFile = "docs/invoice.pdf.exe";
        Check(Advice.For(e).Kind == ToastKind.Suspicious, "also inside a zip and without detections");
    }

    static void Glances()
    {
        foreach (var lang in new[] { AppLanguage.French, AppLanguage.English })
        {
            Loc.SetMode(lang);
            for (int i = 0; i < 3; i++) Check(Fact.For(Glance("x.exe", i)) is { Count: 5 } f && f.All(x => x.Caption.Length > 0 && x.Value.Length is > 0 and < 40 && !x.Value.Contains('{')), $"{lang} {i}: five short facts");
        }
        var argus = Fact.For(Glance("x.exe", 0));
        Check(argus[0].Sign == Sign.Good && argus[1..].All(f => f.Sign == Sign.Careful), "doubts stand out: " + string.Join(", ", argus.Select(f => f.Value)));
        Check(Fact.For(Glance("x.exe", 1)) is [{ Sign: Sign.Bad }, { Sign: Sign.Bad }, ..] d && d[0].Tip.StartsWith("Microsoft, Kaspersky"), "danger shows in red, big names first");
        Check(Fact.For(Glance("x.exe", 2)).Count(f => f.Sign != Sign.Neutral) == 1, "a clean file stays quiet");
        Check(Fact.For(new HistoryEntry { FileName = "old", Status = "Clean", Tier = "Clean", Total = 70 }).Count == 5, "older entries without details");
        foreach (var lang in new[] { AppLanguage.French, AppLanguage.English })
        {
            Loc.SetMode(lang);
            for (int i = 0; i < 3; i++)
            {
                var brief = Advice.Brief(Glance("x.exe", i));
                Console.WriteLine($"  [{lang}] {brief}");
                Check(brief.Length is > 20 and < 190 && brief.EndsWith('.') && !brief.Contains("YARA") && !brief.Contains("NSIS") && !brief.Contains('{'), $"{lang} {i}: notification is short and plain");
            }
        }
        Check(Advice.Brief(Glance("x.exe", 1)).Contains("Microsoft"), "danger names the engines first");
        Check(Advice.Brief(new HistoryEntry { FileName = "x", Status = "Suspicious", Tier = "Suspicious", LocalRules = { "MALPEDIA_Win_X1_Auto" } }).Contains("X1"), "a local match alone is explained");
        using var s = new ResultSummary();
        s.Show(null); s.Show(new HistoryEntry { FileName = "x", Status = "Error", Failure = "Offline" });
        Check(s.AccessibleName!.Contains("VirusTotal can't be reached"), "no verdict: says why");
    }

    // ---------- malware rules on this PC ----------

    const string Marker = "vt-watcher harmless test marker";
    static byte[] RulesZip(string source, string name = "packages/core/yara-rules-core.yar")
    {
        using var ms = new MemoryStream();
        using (var z = new ZipArchive(ms, ZipArchiveMode.Create, true)) { using var w = new StreamWriter(z.CreateEntry(name).Open()); w.Write(source); }
        return ms.ToArray();
    }
    static readonly string TestRules = "import \"pe\"\nrule MALPEDIA_Win_Test_Family_Auto { strings: $a = \"" + Marker + "\" condition: $a }\nrule SIGNATURE_BASE_Never { condition: filesize == 1 and pe.is_pe }";
    static void InstallRules() { Directory.CreateDirectory(YaraRules.Folder); File.WriteAllBytes(YaraRules.FilePath, RulesZip(TestRules)); }

    static void RuleNames()
    {
        void Is(string rule, YaraNames.Kind kind, string name) { var r = YaraNames.Read(rule); Check(r.Kind == kind && r.Name == name, $"{rule}: got {r}"); }
        Is("MALPEDIA_Win_Bit_Rat_Auto", YaraNames.Kind.Malware, "Bit Rat");
        Is("MALPEDIA_Win_Cicada3301_Auto", YaraNames.Kind.Malware, "Cicada3301");
        Is("DITEKSHEN_MALWARE_Win_Godzilla", YaraNames.Kind.Malware, "Godzilla");
        Is("SEKOIA_Infostealer_Win_Whitesnake_Xor_Rc4_July12", YaraNames.Kind.Malware, "Whitesnake Xor Rc4");
        Is("ARKBIRD_SOLG_RAN_Fuxsocy_May_2021_1", YaraNames.Kind.Malware, "Fuxsocy");
        Is("SEKOIA_Tool_Sharpnbtscan_Strings", YaraNames.Kind.Tool, "Sharpnbtscan");
        Is("SIGNATURE_BASE_HKTL_NET_GUID_AMSI_Handler", YaraNames.Kind.Tool, "AMSI Handler");
        Is("ELCEEF_Suspicious_SFX", YaraNames.Kind.Other, "Suspicious SFX");
        Is("SIGNATURE_BASE_SUSP_EXPL_LNX_CUPS_CVE_2024_47177_Sep24", YaraNames.Kind.Other, "SUSP EXPL LNX CUPS CVE 2024 47177 Sep24");
        Is("FIREEYE_RT_Loader_Win_Generic_19", YaraNames.Kind.Other, "Loader Win Generic 19");
        Is("odd", YaraNames.Kind.Other, "odd");
        Check(YaraNames.Explain(new[] { "ELCEEF_Suspicious_SFX", "MALPEDIA_Win_A_Auto", "MALPEDIA_Win_B_Auto" }).ToList() is [var first, _] && first.Contains("A, B"), "malware first, grouped");
    }

    static void RuleVerdicts()
    {
        const VerdictTier C = VerdictTier.Clean, L = VerdictTier.LowConfidence, S = VerdictTier.Suspicious, M = VerdictTier.Malicious;
        Check(VerdictClassifier.WithLocal(C, 0, 0) == C && VerdictClassifier.WithLocal(M, 9, 0) == M, "no match changes nothing");
        Check(VerdictClassifier.WithLocal(C, 0, 5) == S, "matches alone: review, never DANGER");
        Check(VerdictClassifier.WithLocal(L, 1, 1) == M && VerdictClassifier.WithLocal(M, 0, 1) == M, "with one engine: DANGER");
        var e = Case(S, 400, 900, SignatureState.Valid, 400, "A", "B", "C", "D"); e.LocalRules.Add("MALPEDIA_Win_X_Auto");
        Check(Advice.For(e).Kind == ToastKind.Suspicious, "a match removes the benefit of the doubt");
        var c = Case(C, 400, 900, SignatureState.None, 0); c.LocalChecked = true;
        Check(Advice.For(c).Reasons.Any(r => r.Sign == Sign.Neutral && r.Text.Contains("malware rules")), "no match is not a good sign");
        foreach (var status in new[] { "Error", "NoKey", "Pending" })
            Check(Advice.For(new HistoryEntry { FileName = "x", Status = status, Failure = "Offline", LocalRules = { "MALPEDIA_Win_X_Auto" } }).Kind == ToastKind.Suspicious, status + " with a match is a warning");
    }

    static void RuleScans()
    {
        InstallRules();
        string bad = "one " + Marker, both = "two " + Marker;
        Vt.Known[Sha(bad)] = (0, 70); Vt.Known[Sha(both)] = (1, 70); Vt.Known[Sha("fine")] = (0, 70);
        var warned = new ConcurrentQueue<HistoryEntry>();
        ScanService Start(AppConfig? c = null) { var x = Go(c); x.LocalMatch += warned.Enqueue; return x; }
        HistoryEntry? Of(string name) => Done.Select(d => d.E).LastOrDefault(e => e.FileName == name);
        var cfg = Cfg();
        using (var s = Start(cfg))
        {
            Put("fine.exe", "fine");
            Check(Wait(() => Of("fine.exe") != null, 20000) && Of("fine.exe") is { ResolvedTier: VerdictTier.Clean, LocalChecked: true, LocalRules.Count: 0 }, "no match: clean, marked as checked");
            Put("bad é.exe", bad);
            Check(Wait(() => Of("bad é.exe") != null, 20000) && Of("bad é.exe") is { ResolvedTier: VerdictTier.Suspicious } b && b.LocalRules.Single() == "MALPEDIA_Win_Test_Family_Auto", "match, no engine: review");
            Put("both.exe", both);
            Check(Wait(() => Of("both.exe") != null, 20000) && Of("both.exe")!.ResolvedTier == VerdictTier.Malicious, "match and one engine: DANGER");
            Zip("mix.zip", ("readme.txt", "x"), ("ok.exe", "fine"), ("sub/bad.exe", bad));
            Check(Wait(() => Of("mix.zip") != null, 20000) && Of("mix.zip") is { ResolvedTier: VerdictTier.Suspicious, InnerFile: "sub/bad.exe" }, "found inside a zip");
            Check(warned.IsEmpty, "no early warning when VirusTotal answers at once");

            Vt.AnalysisTotal = 0;   // VirusTotal ends without a result
            Put("odd.exe", "three " + Marker);
            Check(Wait(() => Of("odd.exe") != null, 20000) && Of("odd.exe") is { ResolvedTier: VerdictTier.Suspicious, Total: 0 } o && !o.VerdictText.Contains("0/0") && !o.ReasonSummary.Contains("0/0"), "VirusTotal has no result: the match still counts");
            Check(warned.Count == 1 && warned.First().FileName == "odd.exe", "warned before the upload");
            cfg.LocalRules = false;
            Vt.Known[Sha("four " + Marker)] = (0, 70);
            Put("off.exe", "four " + Marker);
            Check(Wait(() => Of("off.exe") != null, 20000) && Of("off.exe") is { ResolvedTier: VerdictTier.Clean, LocalChecked: false }, "switched off: not used");
        }
        warned.Clear();
        using (Start(Cfg("")))
        {
            Put("nokey.exe", "five " + Marker);
            Check(Wait(() => warned.Count == 1, 20000) && NotChecked.IsEmpty && HistoryStore.Load().First(e => e.FileName == "nokey.exe").LocalRules.Count == 1, "works without a key, one warning instead of NOT CHECKED");
        }
        File.WriteAllText(YaraRules.FilePath, "broken");
        Vt.Known[Sha("six")] = (0, 70);
        using (Start()) { Put("six.exe", "six"); Check(Wait(() => Of("six.exe") != null, 20000) && Of("six.exe") is { ResolvedTier: VerdictTier.Clean, LocalChecked: false }, "broken rules never block a scan"); }
    }

    static void RulesDownload()
    {
        using var server = new HttpListener();
        var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0); probe.Start(); int port = ((IPEndPoint)probe.LocalEndpoint).Port; probe.Stop();
        var url = $"http://localhost:{port}"; server.Prefixes.Add(url + "/"); server.Start();
        byte[] zip = RulesZip(TestRules); string? digest = null; string site = url; int downloads = 0, asks = 0;
        _ = Task.Run(async () =>
        {
            while (server.IsListening)
            {
                HttpListenerContext c; try { c = await server.GetContextAsync(); } catch { return; }
                byte[] reply;
                if (c.Request.Url!.AbsolutePath.StartsWith("/repos/"))
                {
                    asks++;
                    reply = Encoding.UTF8.GetBytes($"{{\"tag_name\":\"20261220\",\"assets\":[{{\"name\":\"yara-forge-rules-core.zip\",\"digest\":\"sha256:{digest ?? Convert.ToHexString(SHA256.HashData(zip)).ToLowerInvariant()}\",\"browser_download_url\":\"{site}/YARAHQ/yara-forge/releases/download/20261220/yara-forge-rules-core.zip\"}}]}}");
                }
                else { downloads++; reply = zip; }
                c.Response.OutputStream.Write(reply); c.Response.Close();
            }
        });
        YaraRules.ApiBase = YaraRules.SiteBase = url; YaraRules.MinRules = 2;
        void Update(bool asked = false) => YaraRules.UpdateAsync(asked).Wait();
        bool Left() => Directory.Exists(YaraRules.Folder) && Directory.GetFiles(YaraRules.Folder, "*.new").Length > 0;

        digest = new string('0', 64); Update();
        Check(!YaraRules.Available && YaraRules.Failed && !Left(), "wrong checksum refused");
        digest = null; site = "https://evil.example"; Update();
        Check(!YaraRules.Available && downloads == 1, "foreign address refused");
        site = url; Update();
        Check(YaraRules.Available && !YaraRules.Failed && YaraRules.Describe() == "2 rules, version of 2026-12-20", "installed: " + YaraRules.Describe());
        Check(Directory.GetFiles(YaraRules.Folder, "*.yar").Length == 0, "never unpacked on disk");
        int before = asks; Update();
        Check(asks == before, "not asked again within a week");
        before = downloads; Update(asked: true);
        Check(downloads == before, "same version is not downloaded twice");
        var good = File.ReadAllBytes(YaraRules.FilePath);
        zip = RulesZip("rule only_one { condition: false }"); Update(asked: true);
        Check(YaraRules.Failed && good.AsSpan().SequenceEqual(File.ReadAllBytes(YaraRules.FilePath)) && !Left(), "rules that don't work never replace good ones");
        zip = RulesZip(TestRules + "\nrule Third { condition: false }"); Update(asked: true);
        Check(!YaraRules.Failed && YaraRules.Describe().StartsWith("3 "), "update installed");
        File.Delete(YaraRules.FilePath); before = asks; Update();
        Check(asks == before && !YaraRules.Available, "removed by an antivirus: not fetched again every hour");
        Update(asked: true);
        Check(YaraRules.Available, "but on request");
        server.Stop();
    }

    // ---------- pictures ----------

    static void Screens(string outDir)
    {
        _case = 900;
        AppPaths.DataDir = Path.Combine(Root, "screens");
        InstallRules(); JsonFile.Save(Path.Combine(YaraRules.Folder, "rules.json"), new YaraRules.Info { Tag = "20261220", Count = 5088 });
        Dir = Root;
        Directory.CreateDirectory(outDir);
        var hits = new List<HistoryEngineHit> { new() { EngineName = "Microsoft", Result = "Trojan:Win32/Test" }, new() { EngineName = "Kaspersky", Result = "HEUR:Trojan" } };
        var file = Path.Combine(Root, "preview.exe"); File.WriteAllText(file, "preview");
        void Add(string name, string status, Action<HistoryEntry>? more = null)
        {
            var e = new HistoryEntry { Id = name, Timestamp = DateTime.Now, FileName = name, Status = status, Total = 70, Link = "x", FullPath = file, FileHash = Sha("preview") };
            if (VerdictClassifier.TryParseTier(status) is VerdictTier.Clean or VerdictTier.LowConfidence or VerdictTier.Suspicious or VerdictTier.Malicious) e.Tier = status;
            more?.Invoke(e);
            HistoryStore.Upsert(e);
        }
        Add("notes.docx", "NotUploaded"); Add("locked.zip", "Incomplete", e => { e.Locked = true; e.ItemsSkipped = 1; });
        Add("driver-setup.exe", "Error", e => e.Failure = "Offline"); Add("tool.exe", "LowConfidence", e => e.EngineHits = new() { new() { EngineName = "Bkav" } });
        Add("7zip-setup.exe", "Clean"); Add("free-game.zip", "Malicious", e =>
        {
            var g = Glance("free-game.zip", 1);
            e.EngineHits = g.EngineHits; e.Malicious = g.Malicious; e.InnerFile = g.InnerFile; e.ItemsInside = 3; e.LocalChecked = true; e.LocalRules = g.LocalRules;
            e.FirstSubmitted = g.FirstSubmitted; e.UniqueSources = g.UniqueSources; e.Signature = g.Signature; e.VotesMalicious = g.VotesMalicious;
        });
        foreach (var n in new[] { "free-game-crack.exe", "invoice_scan.scr" })
        {
            var p = Path.Combine(Root, n); File.WriteAllText(p, n); Quarantine.Add(p, Sha(n), "Malicious", "");
        }
        var icon = (Icon)typeof(TrayAppContext).GetMethod("LoadEmbeddedIcon", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, new object[] { false })!;
        using (var alert = (Icon)typeof(TrayAppContext).GetMethod("LoadEmbeddedIcon", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, new object[] { true })!)
        using (var pair = new Bitmap(330, 160)) using (var g = Graphics.FromImage(pair))
        {
            g.Clear(Color.FromArgb(32, 32, 32));
            g.DrawImage(icon.ToBitmap(), 0, 0, 160, 160); g.DrawImage(alert.ToBitmap(), 170, 0, 160, 160);
            pair.Save($"{outDir}/tray.png");
        }
        foreach (var theme in new[] { ThemeMode.Light, ThemeMode.Dark })
            foreach (var lang in new[] { AppLanguage.English, AppLanguage.French })
            {
                Theme.SetMode(theme); Loc.SetMode(lang);
                var tag = $"{theme}-{lang}".ToLowerInvariant();
                var cfg = Cfg(); cfg.QuarantineDangerous = true; cfg.WatchFolders = new() { @"C:\Users\vm\Downloads", @"D:\Shared" };
                using var set = new SettingsForm(cfg, icon, () => (VerdictTier.Suspicious, Loc.N(2, "{0} file waiting", "{0} files waiting", 2)));
                Shot(set, $"{outDir}/settings-{tag}.png", f =>
                {
                    var scroll = All(f).OfType<ScrollPanel>().First();
                    Check(!scroll.HorizontalScroll.Visible, $"settings {tag}: no horizontal scrollbar");
                    // The window can be shorter than its content on this screen, so draw the whole list as well.
                    var body = scroll.Controls[0];
                    using var b = new Bitmap(body.Width, body.Height); body.DrawToBitmap(b, body.ClientRectangle); b.Save($"{outDir}/settings-body-{tag}.png");
                });
                foreach (var (n, en) in new[] { ("a-argus", Glance("new-tool_0.9.2_x64-setup.exe", 0)), ("b-danger", Glance("free-game.zip", 1)), ("c-clean", Glance("7zip-setup.exe", 2)), ("d-locked", new HistoryEntry { FileName = "photos.zip", Status = "Incomplete", Locked = true, ItemsSkipped = 1 }) })
                    foreach (var w in new[] { 940, 640 })
                    {
                        using var host = new Form { ClientSize = new Size(w * 5 / 2, ResultSummary.NeededHeight) };
                        var one = new ResultSummary { Dock = DockStyle.Fill }; host.Controls.Add(one); one.ApplyTheme(); one.Show(en);
                        Shot(host, $"{outDir}/glance-{n}-{w}-{tag}.png", _ => { });
                    }
                using var his = new HistoryForm(icon, _ => { }, _ => { });
                Shot(his, $"{outDir}/history-{tag}.png", f => Buttons(f, "history " + tag));
                using var small = new HistoryForm(icon, _ => { }, _ => { });
                small.Load += (s, e) => small.Size = small.MinimumSize;
                Shot(small, $"{outDir}/history-min-{tag}.png", f => Buttons(f, "history minimum " + tag));
                var danger = Case(VerdictTier.Malicious, 3, 40, SignatureState.None, 0, "Microsoft", "Kaspersky", "E3", "E4", "E5", "E6", "E7", "E8", "E9", "E10", "E11", "E12");
                danger.FileName = "free-game.zip"; danger.InnerFile = "game/setup.exe"; danger.ThreatName = "trojan.agent/stealer"; danger.Site = "free-games.example"; danger.VotesMalicious = 4;
                var doubt = Case(VerdictTier.Suspicious, 8, 751, SignatureState.Valid, 8); doubt.FileName = "new-tool_0.9.2_x64-setup.exe"; doubt.Publisher = "Example Technology Ltd"; doubt.Reputation = -10; doubt.VotesMalicious = 1; doubt.Site = "github.com (release-assets.githubusercontent.com)";
                var fine = Case(VerdictTier.LowConfidence, 400, 900, SignatureState.Valid, 400, "Bkav"); fine.FileName = "tool.exe"; fine.Publisher = "Example Corp"; fine.Site = "example.com";
                var clean = Case(VerdictTier.Clean, 0, 1, SignatureState.None, 0); clean.FileName = "my-first-app.exe";
                var rule = Case(VerdictTier.Suspicious, 2, 3, SignatureState.None, 0); rule.FileName = "photo-tool-setup.exe"; rule.LocalChecked = true; rule.LocalRules.Add("MALPEDIA_Win_Agent_Tesla_Auto");
                clean.LocalChecked = true;
                foreach (var (name, entry) in new[] { ("rule", rule), ("danger", danger), ("doubt", doubt), ("fine", fine), ("clean", clean) })
                {
                    entry.FullPath = file; entry.FileHash = Sha("preview"); entry.Link = "https://x"; entry.Id = name;
                    foreach (var min in new[] { false, true })
                    {
                        using var res = new ResultForm(icon, entry, _ => { }, () => { });
                        if (min) res.Load += (s, e) => res.Size = res.MinimumSize;
                        Shot(res, $"{outDir}/result-{name}{(min ? "-min" : "")}-{tag}.png", f =>
                        {
                            Buttons(f, $"result {name} {min} {tag}");
                            Check(!All(f).OfType<ScrollPanel>().First().HorizontalScroll.Visible, $"result {name} {min} {tag}: no sideways scrolling");
                        });
                    }
                }
                using var q = new QuarantineForm(icon);
                Shot(q, $"{outDir}/quarantine-{tag}.png", f => Buttons(f, "quarantine " + tag));
            }
    }

    static HistoryEntry Glance(string name, int which)
    {
        var e = which switch
        {
            0 => Case(VerdictTier.Suspicious, 5, 751, SignatureState.Valid, 8),
            1 => Case(VerdictTier.Malicious, 3, 40, SignatureState.None, 0, "Microsoft", "Kaspersky", "E3", "E4", "E5", "E6", "E7", "E8", "E9", "E10", "E11", "E12"),
            _ => Case(VerdictTier.Clean, 900, 9000, SignatureState.None, 0)
        };
        e.FileName = name; e.LocalChecked = true;
        if (which == 0) { e.Publisher = "Example Technology Ltd"; e.VotesMalicious = 1; e.Reputation = -10; e.YaraRuleNames.Add("NSIS"); }
        if (which == 1) { e.InnerFile = "game/setup.exe"; e.LocalRules.Add("MALPEDIA_Win_Agent_Tesla_Auto"); e.VotesMalicious = 4; }
        return e;
    }

    static IEnumerable<Control> All(Control c) => c.Controls.Cast<Control>().SelectMany(x => All(x).Prepend(x));

    static void Buttons(Form f, string what)
    {
        foreach (var b in All(f).OfType<RoundedButton>())
        {
            var r = f.RectangleToClient(b.RectangleToScreen(b.ClientRectangle));
            Check(f.ClientRectangle.Contains(r), $"{what}: button '{b.Text}' {r} outside {f.ClientRectangle}");
        }
        foreach (var c in All(f).OfType<Card>().Where(c => c.Visible))
        {
            var r = f.RectangleToClient(c.RectangleToScreen(c.ClientRectangle));
            Check(r.Right <= f.ClientRectangle.Right, $"{what}: card cut off at the right, {r}");
        }
    }

    static void Shot(Form f, string path, Action<Form> check)
    {
        f.Show();
        for (int i = 0; i < 15; i++) { Application.DoEvents(); Thread.Sleep(10); }
        using var b = new Bitmap(f.Width, f.Height);
        f.DrawToBitmap(b, new Rectangle(Point.Empty, f.Size));
        b.Save(path);
        check(f);
        f.Close();
    }
}

/// <summary>Enough of the VirusTotal API to exercise every path. Never contacts the internet.</summary>
sealed class FakeVt
{
    readonly HttpListener _listener = new();
    public string Url { get; }
    public readonly ConcurrentDictionary<string, (int Bad, int Total)> Known = new();
    public readonly ConcurrentQueue<string> Uploads = new();
    public volatile int Force, PollsUntilDone, AnalysisTotal, BigUploads, Requests;
    public (string Tag, string Page) Release;
    public readonly ConcurrentDictionary<string, byte[]> Files = new();
    public volatile string Extra = "";   // more report attributes, ready for JSON
    int _polls;

    public FakeVt()
    {
        var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        probe.Start(); int port = ((IPEndPoint)probe.LocalEndpoint).Port; probe.Stop();
        Url = $"http://localhost:{port}";
        _listener.Prefixes.Add(Url + "/");
        _listener.Start();
        _ = Task.Run(async () => { while (true) { var c = await _listener.GetContextAsync(); _ = Task.Run(() => Handle(c)); } });
    }

    public void Reset() { Known.Clear(); Uploads.Clear(); Extra = ""; Force = PollsUntilDone = BigUploads = Requests = _polls = 0; AnalysisTotal = 70; }

    void Handle(HttpListenerContext c)
    {
        Interlocked.Increment(ref Requests);
        var path = c.Request.Url!.AbsolutePath;
        if (Force != 0) { Reply(c, Force, "{}"); return; }
        if (path.StartsWith("/repos/")) { Reply(c, 200, $"{{\"tag_name\":\"{Release.Tag}\",\"html_url\":\"{Release.Page}\",\"assets\":[{{\"name\":\"update.json\",\"browser_download_url\":\"{Url}/me/app/manifest\"}},{{\"name\":\"VTWatcher-Setup.exe\",\"browser_download_url\":\"{Url}/me/app/setup\"}}]}}"); return; }
        if (Files.TryGetValue(path, out var bytes)) { c.Response.OutputStream.Write(bytes); c.Response.Close(); return; }
        if (c.Request.HttpMethod == "POST")
        {
            using var ms = new MemoryStream(); c.Request.InputStream.CopyTo(ms);
            var body = ms.ToArray();
            int start = body.AsSpan().IndexOf("\r\n\r\n"u8) + 4, end = body.AsSpan().LastIndexOf("\r\n--"u8);
            var head = Encoding.UTF8.GetString(body, 0, start);   // the real large-file endpoint is this strict
            if (!head.Contains("name=\"file\"; filename=\"") || head.Contains("filename*") || c.Request.ContentType!.Contains('"')) { Reply(c, 400, "{}"); return; }
            if (path == "/files" && end - start > 32 * 1024 * 1024) { Reply(c, 413, "{}"); return; }
            if (path == "/big") Interlocked.Increment(ref BigUploads);
            var sha = Convert.ToHexString(SHA256.HashData(body.AsSpan(start, end - start))).ToLowerInvariant();
            Uploads.Enqueue(sha);
            Reply(c, 200, $"{{\"data\":{{\"id\":\"an-{sha}==\"}}}}");
        }
        else if (path == "/files/upload_url") Reply(c, 200, $"{{\"data\":\"{Url}/big\"}}");
        else if (path.StartsWith("/analyses/"))
        {
            bool done = Interlocked.Increment(ref _polls) > PollsUntilDone;
            Reply(c, 200, $"{{\"data\":{{\"attributes\":{{\"status\":\"{(done ? "completed" : "queued")}\",{Stats("stats", "results", 0, AnalysisTotal)}}}}}}}");
        }
        else if (Known.TryGetValue(path["/files/".Length..], out var k))
            Reply(c, 200, $"{{\"data\":{{\"attributes\":{{{Extra}{Stats("last_analysis_stats", "last_analysis_results", k.Bad, k.Total)}}}}}}}");
        else Reply(c, 404, "{}");
    }

    static string Stats(string stats, string results, int bad, int total) =>
        $"\"{stats}\":{{\"malicious\":{bad},\"suspicious\":0,\"harmless\":0,\"undetected\":{total - bad}}},\"{results}\":{{" +
        string.Join(",", Enumerable.Range(0, bad).Select(i => $"\"E{i}\":{{\"category\":\"malicious\",\"engine_name\":\"E{i}\",\"result\":\"T\"}}")) + "}";

    static void Reply(HttpListenerContext c, int code, string json)
    {
        try { c.Response.StatusCode = code; var b = Encoding.UTF8.GetBytes(json); c.Response.OutputStream.Write(b); c.Response.Close(); } catch { }
    }
}
