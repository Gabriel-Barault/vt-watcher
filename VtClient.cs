using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace VTWatcherApp;

public class EngineHit
{
    public string EngineName = "";
    public string Category = "";   // "malicious" or "suspicious"
    public string? Result;         // detection/signature name, e.g. "Trojan.Generic"
}

public class ScanResult
{
    public int Malicious;
    public int Suspicious;
    public int Total;
    public string Hash = "";

    // Confidence-tier inputs (see VERDICT_TIERS_SPEC.md). All optional on VT's side -> safe defaults.
    public List<EngineHit> Hits = new();       // engines with category malicious or suspicious
    public int Reputation;
    public int VotesMalicious;
    public int VotesHarmless;
    public List<string> Tags = new();
    public int YaraHits;
    public List<string> YaraRuleNames = new();

    public DateTime? FirstSubmitted;   // UTC
    public int UniqueSources;
    public string ThreatName = "";
    public string Signer = "";         // only if VirusTotal found the signature valid
    public DateTime? SignerSince;
}

public enum VtFailure { NoKey, BadKey, Offline, Quota, Server, FileBusy, TooLarge, Refused }

public sealed class VtException : Exception
{
    public VtFailure Failure { get; }
    public VtException(VtFailure failure, string message) : base(message) { Failure = failure; }
}

/// <summary>Single VirusTotal requests; ScanService decides what to ask and when to retry.</summary>
public sealed class VtClient
{
    public const long SimpleUploadBytes = 32L * 1024 * 1024;
    public const long MaxUploadBytes = 650L * 1024 * 1024;

    public static string ApiBase { get; set; } = "https://www.virustotal.com/api/v3";

    // Timeouts are per request: a 650 MB upload needs far longer than a lookup.
    private static readonly HttpClient Http = new() { Timeout = Timeout.InfiniteTimeSpan };
    private static readonly TimeSpan Short = TimeSpan.FromSeconds(60);
    private readonly string _apiKey;

    public VtClient(string apiKey) { _apiKey = apiKey; }

    /// <summary>
    /// True/false = VirusTotal accepts/rejects the key; null = no clear answer (offline, over quota).
    /// Skips the rate limiter: someone is waiting in front of the Settings window.
    /// </summary>
    public async Task<bool?> CheckKeyAsync()
    {
        const string eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";   // the standard harmless test file
        try
        {
            using var _ = await SendAsync(HttpMethod.Get, $"{ApiBase}/files/{eicar}", null, TimeSpan.FromSeconds(10), default,
                notFoundIsNull: true, limited: false);
            return true;
        }
        catch (VtException ex) { return ex.Failure == VtFailure.BadKey ? false : null; }
    }

    /// <summary>The existing report, or null if VirusTotal has no finished one for this hash.</summary>
    public async Task<ScanResult?> LookupAsync(string sha256, CancellationToken ct)
    {
        using var doc = await SendAsync(HttpMethod.Get, $"{ApiBase}/files/{sha256}", null, Short, ct, notFoundIsNull: true);
        if (doc == null || !TryAttributes(doc, out var attrs)) return null;
        var result = new ScanResult { Hash = sha256 };
        ReadStats(attrs, "last_analysis_stats", result);
        // A file uploaded moments ago has a report with no engine results yet. That is not "0 detections".
        if (result.Total == 0) return null;
        ParseEngineResults(attrs, "last_analysis_results", result);
        ParseCommunity(attrs, result);
        return result;
    }

    /// <summary>Uploads a file and returns the analysis id to poll.</summary>
    public async Task<string> UploadAsync(Stream stream, long length, string name, CancellationToken ct)
    {
        if (length > MaxUploadBytes) throw new VtException(VtFailure.TooLarge, "over 650 MB");
        var url = $"{ApiBase}/files";
        if (length > SimpleUploadBytes)
        {
            using var urlDoc = await SendAsync(HttpMethod.Get, $"{ApiBase}/files/upload_url", null, Short, ct);
            url = urlDoc!.RootElement.GetProperty("data").GetString()!;
            // The documented sample is http://; never send a file or the key unencrypted.
            if (url.StartsWith("http://www.virustotal.com", StringComparison.OrdinalIgnoreCase)) url = "https" + url[4..];
        }

        // Written the way browsers do it: the large-file endpoint answers 400 to .NET's default form
        // (quoted boundary, unquoted names, extra filename* field).
        var boundary = "----VTWatcher" + Guid.NewGuid().ToString("N");
        using var form = new MultipartFormDataContent(boundary);
        form.Headers.Remove("Content-Type");
        form.Headers.TryAddWithoutValidation("Content-Type", "multipart/form-data; boundary=" + boundary);
        var safeName = string.Concat(name.Select(c => c is >= ' ' and <= '~' and not '"' and not '\\' ? c : '_'));
        var file = new StreamContent(stream);
        file.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        file.Headers.ContentLength = length;   // zip entry streams cannot report it themselves
        file.Headers.TryAddWithoutValidation("Content-Disposition", $"form-data; name=\"file\"; filename=\"{safeName}\"");
        form.Add(file);

        // At least 5 minutes, plus enough for a slow 1 Mbit/s uplink.
        var timeout = TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(length / 125_000.0);
        using var doc = await SendAsync(HttpMethod.Post, url, form, timeout, ct);
        return doc!.RootElement.GetProperty("data").GetProperty("id").GetString()!;
    }

    /// <summary>The finished analysis, or null while engines are working. Total can be 0: no engine could read it.</summary>
    public async Task<ScanResult?> PollAsync(string analysisId, string sha256, CancellationToken ct)
    {
        using var doc = await SendAsync(HttpMethod.Get, $"{ApiBase}/analyses/{Uri.EscapeDataString(analysisId)}", null, Short, ct);
        if (!TryAttributes(doc!, out var attrs)) return null;
        if (!attrs.TryGetProperty("status", out var status) || status.GetString() != "completed") return null;

        var result = new ScanResult { Hash = sha256 };
        ReadStats(attrs, "stats", result);
        ParseEngineResults(attrs, "results", result);

        // The analysis endpoint carries no community data; fetch the file report once for it.
        try
        {
            using var report = await SendAsync(HttpMethod.Get, $"{ApiBase}/files/{sha256}", null, Short, ct, notFoundIsNull: true);
            if (report != null && TryAttributes(report, out var a)) ParseCommunity(a, result);
        }
        catch (VtException ex) { Logger.Log($"Community-data follow-up failed (non-fatal): {ex.Message}"); }
        return result;
    }

    private async Task<JsonDocument?> SendAsync(HttpMethod method, string url, HttpContent? content, TimeSpan timeout,
        CancellationToken ct, bool notFoundIsNull = false, bool limited = true)
    {
        if (limited) await RateLimiter.WaitAsync(ct);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            using var request = new HttpRequestMessage(method, url) { Content = content };
            request.Headers.Add("x-apikey", _apiKey);
            using var response = await Http.SendAsync(request, limit.Token);
            if (notFoundIsNull && response.StatusCode == HttpStatusCode.NotFound) return null;
            if (!response.IsSuccessStatusCode)
            {
                int code = (int)response.StatusCode;
                throw new VtException(code switch
                {
                    401 or 403 => VtFailure.BadKey,
                    413 => VtFailure.TooLarge,
                    429 => VtFailure.Quota,
                    >= 400 and < 500 => VtFailure.Refused,
                    _ => VtFailure.Server
                }, $"HTTP {code} {Shorten(await response.Content.ReadAsStringAsync(limit.Token))}");
            }
            return JsonDocument.Parse(await response.Content.ReadAsStringAsync(limit.Token));
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new VtException(VtFailure.Offline, "timed out"); }
        catch (HttpRequestException ex) { throw new VtException(VtFailure.Offline, ex.Message); }
        // e.g. a hotel Wi-Fi sign-in page answering instead of VirusTotal
        catch (JsonException ex) { throw new VtException(VtFailure.Server, ex.Message); }
    }

    private static string Shorten(string s) => (s.Length > 300 ? s[..300] : s).ReplaceLineEndings(" ");

    private static bool TryAttributes(JsonDocument doc, out JsonElement attrs)
    {
        attrs = default;
        return doc.RootElement.ValueKind == JsonValueKind.Object
            && doc.RootElement.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Object
            && data.TryGetProperty("attributes", out attrs) && attrs.ValueKind == JsonValueKind.Object;
    }

    private static void ReadStats(JsonElement attrs, string propName, ScanResult result)
    {
        if (!attrs.TryGetProperty(propName, out var stats) || stats.ValueKind != JsonValueKind.Object) return;
        int Get(string n) => stats.TryGetProperty(n, out var v) && v.TryGetInt32(out var i) ? i : 0;
        result.Malicious = Get("malicious");
        result.Suspicious = Get("suspicious");
        result.Total = result.Malicious + result.Suspicious + Get("harmless") + Get("undetected");
    }

    /// <summary>Collects malicious/suspicious engines from an object keyed by engine name. Never throws.</summary>
    private static void ParseEngineResults(JsonElement attrs, string propName, ScanResult result)
    {
        try
        {
            if (!attrs.TryGetProperty(propName, out var results) || results.ValueKind != JsonValueKind.Object) return;
            result.Hits.Clear();
            foreach (var engine in results.EnumerateObject())
            {
                var v = engine.Value;
                if (v.ValueKind != JsonValueKind.Object) continue;
                var category = v.TryGetProperty("category", out var c) && c.ValueKind == JsonValueKind.String ? c.GetString() : null;
                if (category != "malicious" && category != "suspicious") continue;
                var name = v.TryGetProperty("engine_name", out var n) && n.ValueKind == JsonValueKind.String
                    ? n.GetString() ?? engine.Name : engine.Name;
                var res = v.TryGetProperty("result", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : null;
                result.Hits.Add(new EngineHit { EngineName = name, Category = category, Result = res });
            }
        }
        catch (Exception ex) { Logger.Log($"Engine result parse failed (non-fatal): {ex.Message}"); }
    }

    /// <summary>Reads reputation / votes / tags / crowdsourced YARA; each is optional. Never throws.</summary>
    private static void ParseCommunity(JsonElement attrs, ScanResult result)
    {
        try
        {
            if (attrs.TryGetProperty("reputation", out var rep) && rep.ValueKind == JsonValueKind.Number
                && rep.TryGetInt32(out var repVal))
                result.Reputation = repVal;

            if (attrs.TryGetProperty("total_votes", out var votes) && votes.ValueKind == JsonValueKind.Object)
            {
                if (votes.TryGetProperty("malicious", out var vm) && vm.ValueKind == JsonValueKind.Number && vm.TryGetInt32(out var vmv))
                    result.VotesMalicious = vmv;
                if (votes.TryGetProperty("harmless", out var vh) && vh.ValueKind == JsonValueKind.Number && vh.TryGetInt32(out var vhv))
                    result.VotesHarmless = vhv;
            }

            if (attrs.TryGetProperty("tags", out var tags) && tags.ValueKind == JsonValueKind.Array)
            {
                result.Tags.Clear();
                foreach (var t in tags.EnumerateArray())
                    if (t.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(t.GetString()))
                        result.Tags.Add(t.GetString()!);
            }

            if (attrs.TryGetProperty("crowdsourced_yara_results", out var yara) && yara.ValueKind == JsonValueKind.Array)
            {
                result.YaraRuleNames.Clear();
                foreach (var y in yara.EnumerateArray())
                {
                    if (y.ValueKind != JsonValueKind.Object) continue;
                    var rn = y.TryGetProperty("rule_name", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : null;
                    result.YaraRuleNames.Add(string.IsNullOrWhiteSpace(rn) ? "(unnamed rule)" : rn!);
                }
                result.YaraHits = result.YaraRuleNames.Count;
            }
        }
        catch (Exception ex) { Logger.Log($"Community data parse failed (non-fatal): {ex.Message}"); }
        ParseBackground(attrs, result);
    }

    /// <summary>How long VirusTotal has known the file, from how many senders, and who signed it. Never throws.</summary>
    private static void ParseBackground(JsonElement attrs, ScanResult result)
    {
        static string Text(JsonElement o, string name) =>
            o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
        try
        {
            if (attrs.TryGetProperty("first_submission_date", out var first) && first.TryGetInt64(out var unix) && unix > 0)
                result.FirstSubmitted = DateTimeOffset.FromUnixTimeSeconds(unix).UtcDateTime;
            if (attrs.TryGetProperty("unique_sources", out var sources) && sources.TryGetInt32(out var n)) result.UniqueSources = n;
            if (attrs.TryGetProperty("popular_threat_classification", out var threat)) result.ThreatName = Text(threat, "suggested_threat_label");
            if (attrs.TryGetProperty("signature_info", out var sig) && Text(sig, "verified") == "Signed")
            {
                result.Signer = Text(sig, "signers").Split(';')[0].Trim();
                if (sig.TryGetProperty("signers details", out var details) && details.ValueKind == JsonValueKind.Array && details.GetArrayLength() > 0
                    && DateTime.TryParseExact(Text(details[0], "valid from"), "hh:mm tt MM/dd/yyyy", System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out var since)) result.SignerSince = since;
            }
        }
        catch (Exception ex) { Logger.Log($"Background data parse failed (non-fatal): {ex.Message}"); }
    }
}

/// <summary>The free API allows 4 requests a minute; going over answers 429 and wastes the attempt.</summary>
public static class RateLimiter
{
    public static int MaxPerWindow { get; set; } = 4;
    public static TimeSpan Window { get; set; } = TimeSpan.FromSeconds(61);

    private static readonly SemaphoreSlim Gate = new(1);
    private static readonly Queue<DateTime> Sent = new();

    public static async Task WaitAsync(CancellationToken ct)
    {
        await Gate.WaitAsync(ct);
        try
        {
            while (true)
            {
                var now = DateTime.UtcNow;
                while (Sent.Count > 0 && now - Sent.Peek() >= Window) Sent.Dequeue();
                if (Sent.Count < MaxPerWindow) { Sent.Enqueue(now); return; }
                var wait = Window - (now - Sent.Peek());
                await Task.Delay(wait > TimeSpan.Zero ? wait : TimeSpan.FromMilliseconds(10), ct);
            }
        }
        finally { Gate.Release(); }
    }
}
