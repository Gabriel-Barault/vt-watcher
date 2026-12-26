namespace VTWatcherApp;

public enum VerdictTier { Clean, LowConfidence, Suspicious, Malicious, Pending, TooLarge, NoKey, Error, Skipped }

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
        "McAfee", "McAfeeD", "Sophos", "TrendMicro", "Trend Micro", "CrowdStrike", "Avast", "AVG", "Malwarebytes", "F-Secure"
    };

    // signed / peexe / overlay are deliberately absent: they describe format, not behavior.
    private static readonly HashSet<string> RiskyTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "self-delete", "detect-debug-environment", "detect-vm", "anti-vm", "anti-debug", "obfuscated",
        "packed", "anti-sandbox", "persistence", "escalate-priv", "hooking"
    };

    public static List<string> MajorHits(IEnumerable<string> engines) =>
        engines.Where(MajorVendors.Contains).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public static VerdictTier Max(VerdictTier a, VerdictTier b) => Rank(a) >= Rank(b) ? a : b;

    public static int Rank(VerdictTier t) => t switch
    {
        VerdictTier.Clean => 0, VerdictTier.LowConfidence => 1, VerdictTier.Suspicious => 2, VerdictTier.Malicious => 3, _ => -1
    };

    /// <summary>
    /// A rule matched on this PC always deserves a look, but one wrong rule must not raise a DANGER by itself:
    /// that takes at least one antivirus engine that agrees.
    /// </summary>
    public static VerdictTier WithLocal(VerdictTier tier, int engineHits, int localRules) =>
        localRules == 0 ? tier : Max(tier, engineHits > 0 ? VerdictTier.Malicious : VerdictTier.Suspicious);

    public static Verdict Classify(ScanResult r)
    {
        var hits = r.Hits ?? new List<EngineHit>();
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

        VerdictTier community =
            // Tags never raise the tier: VT puts "obfuscated" / "detect-debug-environment" on notepad, explorer,
            // curl, the Firefox installer... They only add context to a verdict other signals already raised.
            r.Reputation <= -20 || r.VotesMalicious >= 3 || r.YaraHits >= 2 ? VerdictTier.Malicious :
            r.Reputation < 0 || r.VotesMalicious >= 1 || r.YaraHits >= 1 ? VerdictTier.Suspicious :
            VerdictTier.Clean;

        var final = Max(engine, community);

        var reason = BuildReason(final, hits.Select(h => h.EngineName).ToList(), r.Total, r.Reputation,
            r.VotesMalicious, r.YaraHits, r.Tags);
        return new Verdict(final, engine, community, reason);
    }

    /// <summary>
    /// "Why" text in the current UI language; only non-zero / non-default parts. History rebuilds it from the
    /// stored facts, so old scans follow a language switch.
    /// </summary>
    public static string BuildReason(VerdictTier tier, IReadOnlyCollection<string> hitEngines, int total,
        int reputation, int votesMalicious, int yaraHits, IEnumerable<string>? tags, int localRules = 0)
    {
        int n = hitEngines.Count;
        var reason = total == 0 ? Loc.T("VirusTotal has no result") : n == 0 ? Loc.T("0/{0} engines flagged", total)
            : Loc.N(n, "1/{0} engines flagged", "{1}/{0} engines flagged", total, n);
        var major = MajorHits(hitEngines);
        if (major.Count > 0)
            reason += Loc.N(major.Count, ", including {0} major vendor ({1})", ", including {0} major vendors ({1})",
                major.Count, string.Join(", ", major));
        else if (n > 0) reason += Loc.T(" (0 from major vendors)");

        var parts = new List<string>();
        if (reputation != 0) parts.Add(Loc.T("Community score {0}", reputation));
        if (votesMalicious > 0)
            parts.Add(Loc.N(votesMalicious, "{0} malicious community vote", "{0} malicious community votes", votesMalicious));
        if (yaraHits > 0)
            parts.Add(Loc.N(yaraHits, "{0} crowdsourced YARA match", "{0} crowdsourced YARA matches", yaraHits));
        if (localRules > 0) parts.Add(Loc.N(localRules, "{0} malware rule matched on this PC", "{0} malware rules matched on this PC", localRules));
        var risky = (tags ?? Array.Empty<string>()).Where(RiskyTags.Contains).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (tier != VerdictTier.Clean && risky.Count > 0)
            parts.Add(Loc.N(risky.Count, "{0} cautionary tag ({1})", "{0} cautionary tags ({1})", risky.Count, string.Join(", ", risky)));

        return parts.Count == 0 ? reason : reason + ". " + string.Join(", ", parts);
    }

    /// <summary>Resolves a stored tier string; empty/unknown -> null so callers fall back to legacy Status.</summary>
    public static VerdictTier? TryParseTier(string? s) =>
        !string.IsNullOrEmpty(s) && Enum.TryParse<VerdictTier>(s, out var t) && Enum.IsDefined(t) ? t : null;
}
