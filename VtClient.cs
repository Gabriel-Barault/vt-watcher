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
    public bool Found;
    public int Malicious;
    public int Suspicious;
    public int Total;
    public string Hash = "";
    public bool Pending;
    public bool TooLarge;
    public string? Error;

    // Confidence-tier inputs (see VERDICT_TIERS_SPEC.md). All optional on VT's side -> safe defaults.
    public List<EngineHit> Hits = new();       // engines with category malicious or suspicious
    public int Reputation;
    public int VotesMalicious;
    public int VotesHarmless;
    public List<string> Tags = new();
    public int YaraHits;
    public List<string> YaraRuleNames = new();
}

public class VtClient
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(60) };
    private readonly string _apiKey;
    private const long MaxUploadBytes = 32L * 1024 * 1024;

    public VtClient(string apiKey)
    {
        _apiKey = apiKey;
        _http.DefaultRequestHeaders.Add("x-apikey", _apiKey);
    }

    public async Task<ScanResult> ScanFileAsync(string filePath, string sha256)
    {
        var result = new ScanResult { Hash = sha256 };

        try
        {
            var reportResp = await _http.GetAsync($"https://www.virustotal.com/api/v3/files/{sha256}");
            if (reportResp.IsSuccessStatusCode)
            {
                var json = await reportResp.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(json);
                var stats = doc.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats");
                result.Found = true;
                result.Malicious = stats.GetProperty("malicious").GetInt32();
                result.Suspicious = stats.GetProperty("suspicious").GetInt32();
                result.Total = result.Malicious + result.Suspicious
                    + stats.GetProperty("harmless").GetInt32()
                    + stats.GetProperty("undetected").GetInt32();
                var fileAttrs = doc.RootElement.GetProperty("data").GetProperty("attributes");
                ParseEngineResults(fileAttrs, "last_analysis_results", result);
                ParseCommunity(fileAttrs, result);
                return result;
            }
            else if (reportResp.StatusCode != System.Net.HttpStatusCode.NotFound)
            {
                result.Error = $"Lookup failed: {(int)reportResp.StatusCode}";
                return result;
            }
        }
        catch (Exception ex)
        {
            result.Error = $"Lookup exception: {ex.Message}";
            return result;
        }

        // Unknown hash - upload for scanning
        var fileInfo = new FileInfo(filePath);
        if (fileInfo.Length > MaxUploadBytes)
        {
            result.TooLarge = true;
            return result;
        }

        try
        {
            using var content = new MultipartFormDataContent();
            await using var fs = File.OpenRead(filePath);
            var streamContent = new StreamContent(fs);
            streamContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            content.Add(streamContent, "file", Path.GetFileName(filePath));

            var uploadResp = await _http.PostAsync("https://www.virustotal.com/api/v3/files", content);
            uploadResp.EnsureSuccessStatusCode();
            var uploadJson = await uploadResp.Content.ReadAsStringAsync();
            using var uploadDoc = JsonDocument.Parse(uploadJson);
            var analysisId = uploadDoc.RootElement.GetProperty("data").GetProperty("id").GetString();

            string status = "queued";
            int attempts = 0;
            JsonElement analysisData = default;
            while (status != "completed" && attempts < 30)
            {
                await Task.Delay(10000);
                attempts++;
                var analysisResp = await _http.GetAsync($"https://www.virustotal.com/api/v3/analyses/{analysisId}");
                analysisResp.EnsureSuccessStatusCode();
                var analysisJson = await analysisResp.Content.ReadAsStringAsync();
                using var analysisDoc = JsonDocument.Parse(analysisJson);
                analysisData = analysisDoc.RootElement.GetProperty("data").GetProperty("attributes").Clone();
                status = analysisData.GetProperty("status").GetString() ?? "queued";
            }

            if (status == "completed")
            {
                var stats = analysisData.GetProperty("stats");
                result.Found = true;
                result.Malicious = stats.GetProperty("malicious").GetInt32();
                result.Suspicious = stats.GetProperty("suspicious").GetInt32();
                result.Total = result.Malicious + result.Suspicious
                    + stats.GetProperty("harmless").GetInt32()
                    + stats.GetProperty("undetected").GetInt32();
                ParseEngineResults(analysisData, "results", result);

                // The analysis endpoint carries no community data; fetch the file report once for it.
                try
                {
                    var followResp = await _http.GetAsync($"https://www.virustotal.com/api/v3/files/{sha256}");
                    if (followResp.IsSuccessStatusCode)
                    {
                        var followJson = await followResp.Content.ReadAsStringAsync();
                        using var followDoc = JsonDocument.Parse(followJson);
                        if (followDoc.RootElement.TryGetProperty("data", out var fd)
                            && fd.TryGetProperty("attributes", out var fa))
                            ParseCommunity(fa, result);
                    }
                }
                catch (Exception ex)
                {
                    Logger.Log($"Community-data follow-up failed (non-fatal): {ex.Message}");
                }
            }
            else
            {
                result.Pending = true;
            }
        }
        catch (Exception ex)
        {
            result.Error = $"Upload exception: {ex.Message}";
        }

        return result;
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
    }
}
