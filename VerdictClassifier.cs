namespace VTWatcherApp;

public enum VerdictTier { Clean, LowConfidence, Suspicious, Malicious, Pending, TooLarge, NoKey, Error }

public sealed record Verdict(VerdictTier Tier, VerdictTier EngineTier, VerdictTier CommunityTier, string ReasonSummary);

/// <summary>
/// Combines AV-engine consensus with VT community signals (see design-system/vt-watcher/VERDICT_TIERS_SPEC.md).
/// FinalTier = max(EngineTier, CommunityTier) by severity rank Clean &lt; LowConfidence &lt; Suspicious &lt; Malicious.
/// </summary>
public static class VerdictClassifier
{
    private static readonly HashSet<string> MajorVendors = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft", "Windows Defender", "Kaspersky", "ESET-NOD32", "BitDefender", "Symantec", "Norton",
        "McAfee", "Sophos", "TrendMicro", "Trend Micro", "CrowdStrike", "Avast", "AVG", "Malwarebytes", "F-Secure"
    };

    // signed / peexe / overlay are deliberately absent: they describe format, not behavior.
    private static readonly HashSet<string> RiskyTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "self-delete", "detect-debug-environment", "detect-vm", "anti-vm", "anti-debug", "obfuscated",
        "packed", "anti-sandbox", "persistence", "escalate-priv", "hooking"
    };

    public static VerdictTier Max(VerdictTier a, VerdictTier b) => Rank(a) >= Rank(b) ? a : b;

    private static int Rank(VerdictTier t) => t switch
    {
        VerdictTier.Clean => 0, VerdictTier.LowConfidence => 1, VerdictTier.Suspicious => 2, VerdictTier.Malicious => 3, _ => -1
    };

    public static Verdict Classify(ScanResult r)
    {
        var hits = r.Hits ?? new List<EngineHit>();
        var majorNames = hits.Where(h => h.Category is "malicious" or "suspicious" && MajorVendors.Contains(h.EngineName))
            .Select(h => h.EngineName).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        int majorHits = hits.Count(h => h.Category is "malicious" or "suspicious" && MajorVendors.Contains(h.EngineName));
        int totalHits = hits.Count;

        VerdictTier engine =
            totalHits == 0 ? VerdictTier.Clean :
            totalHits <= 3 && majorHits == 0 ? VerdictTier.LowConfidence :
            totalHits <= 9 || majorHits == 1 ? VerdictTier.Suspicious :
            VerdictTier.Malicious;

        // Spec's final branch is "totalHits >= 10 || majorHits >= 2"; the elif chain above would
        // send 2+ major hits with <=9 total to Suspicious, so apply the majorHits rule explicitly.
        if (majorHits >= 2) engine = VerdictTier.Malicious;

        var riskyTags = (r.Tags ?? new List<string>()).Where(t => RiskyTags.Contains(t))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        VerdictTier community =
            // NOTE: spec section 6 also lists "riskyTagCount >= 3" as a Malicious floor, but that makes its own
            // worked example (Argus: rep -10, 1 YARA, 3 risky tags) come out Malicious instead of Suspicious.
            // Capability tags alone are weak evidence, so they only ever floor to Suspicious here.
            r.Reputation <= -20 || r.VotesMalicious >= 3 || r.YaraHits >= 2 ? VerdictTier.Malicious :
            r.Reputation < 0 || r.VotesMalicious >= 1 || r.YaraHits >= 1 || riskyTags.Count >= 1 ? VerdictTier.Suspicious :
            VerdictTier.Clean;

        var final = Max(engine, community);

        // ---- reason text: only non-zero / non-default parts ----
        var engineClause = $"{totalHits}/{r.Total} engines flagged";
        if (majorHits > 0)
            engineClause += $", including {majorNames.Count} major vendor{(majorNames.Count == 1 ? "" : "s")} ({string.Join(", ", majorNames)})";
        else if (totalHits > 0)
            engineClause += " (0 from major vendors)";

        var parts = new List<string>();
        if (r.Reputation != 0) parts.Add($"Community score {r.Reputation}");
        if (r.VotesMalicious > 0) parts.Add($"{r.VotesMalicious} malicious community vote{(r.VotesMalicious == 1 ? "" : "s")}");
        if (r.YaraHits > 0) parts.Add($"{r.YaraHits} crowdsourced YARA match{(r.YaraHits == 1 ? "" : "es")}");
        if (riskyTags.Count > 0) parts.Add($"{riskyTags.Count} cautionary tag{(riskyTags.Count == 1 ? "" : "s")} ({string.Join(", ", riskyTags)})");

        var reason = parts.Count == 0 ? engineClause : engineClause + ". " + string.Join(", ", parts);
        return new Verdict(final, engine, community, reason);
    }

    /// <summary>Resolves a stored tier string; empty/unknown -> null so callers fall back to legacy Status.</summary>
    public static VerdictTier? TryParseTier(string? s) =>
        !string.IsNullOrEmpty(s) && Enum.TryParse<VerdictTier>(s, out var t) && Enum.IsDefined(t) ? t : null;
}
