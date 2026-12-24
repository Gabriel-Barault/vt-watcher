using System.Text.Json.Serialization;

namespace VTWatcherApp;

public class HistoryEngineHit
{
    public string EngineName { get; set; } = "";
    public string? Result { get; set; }
}

public class HistoryEntry
{
    public DateTime Timestamp { get; set; }
    public string FileName { get; set; } = "";
    public string FullPath { get; set; } = "";
    public string Status { get; set; } = "";   // Clean, Malicious, TooLarge, Pending, NoKey, Error
    public int Malicious { get; set; }
    public int Suspicious { get; set; }
    public int Total { get; set; }
    public string Hash { get; set; } = "";
    public string Link { get; set; } = "";

    // Added with the confidence-tier system. Entries written before it deserialize with these at
    // their defaults (Tier == "") and fall back to the legacy Status field.
    public string Tier { get; set; } = "";             // VerdictTier enum name
    public string ReasonSummary { get; set; } = "";
    public int Reputation { get; set; }
    public int VotesMalicious { get; set; }
    public int VotesHarmless { get; set; }
    public List<string> Tags { get; set; } = new();
    public List<string> YaraRuleNames { get; set; } = new();
    public List<HistoryEngineHit> EngineHits { get; set; } = new();   // malicious/suspicious engines only

    /// <summary>Effective tier: the stored Tier if valid, else derived from legacy Status. Never throws.</summary>
    [JsonIgnore]
    public VerdictTier ResolvedTier
    {
        get
        {
            var t = VerdictClassifier.TryParseTier(Tier);
            if (t.HasValue) return t.Value;
            return Status switch
            {
                "Clean" => VerdictTier.Clean,
                "Malicious" => VerdictTier.Malicious,
                "TooLarge" => VerdictTier.TooLarge,
                "Pending" => VerdictTier.Pending,
                "NoKey" => VerdictTier.NoKey,
                _ => VerdictTier.Error
            };
        }
    }

    [JsonIgnore]
    public bool HasTier => VerdictClassifier.TryParseTier(Tier).HasValue;

    [JsonIgnore]
    public string VerdictText
    {
        get
        {
            int hits = Malicious + Suspicious;
            if (HasTier)
            {
                switch (ResolvedTier)
                {
                    case VerdictTier.Clean: return Loc.T("Clean ({0}/{1})", hits, Total);
                    case VerdictTier.LowConfidence: return Loc.T("Low confidence ({0}/{1})", hits, Total);
                    case VerdictTier.Suspicious: return Loc.T("Review recommended ({0}/{1})", hits, Total);
                    case VerdictTier.Malicious: return Loc.T("DANGER ({0}/{1})", hits, Total);
                }
            }
            return Status switch
            {
                "Clean" => Loc.T("Clean ({0}/{1})", 0, Total),
                "Malicious" => Loc.T("DANGER ({0}/{1})", Malicious, Total),
                "TooLarge" => Loc.T("Too large to scan"),
                "Pending" => Loc.T("Scan pending"),
                "NoKey" => Loc.T("Skipped (no API key)"),
                "Error" => Loc.T("Error"),
                "" => Loc.T("Unknown"),
                _ => Status
            };
        }
    }
}
