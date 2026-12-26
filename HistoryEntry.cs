using System.Text.Json.Serialization;

namespace VTWatcherApp;

public class HistoryEngineHit
{
    public string EngineName { get; set; } = "";
    public string? Result { get; set; }
}

public class HistoryEntry
{
    public string Id { get; set; } = "";       // empty in entries written before 1.1
    public DateTime Timestamp { get; set; }
    public string FileName { get; set; } = "";
    public string FullPath { get; set; } = "";
    public string Status { get; set; } = "";   // tier name, or one of the states in VerdictText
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

    // Added in 1.1.
    public string FileHash { get; set; } = "";         // the file on disk; Hash is the scanned program (differs for zips)
    public string InnerFile { get; set; } = "";        // zip: the program this verdict is about
    public int ItemsInside { get; set; }               // zip: programs checked
    public int ItemsSkipped { get; set; }              // zip: things that could not be checked
    public bool Locked { get; set; }                   // zip: password-protected
    public string Failure { get; set; } = "";          // VtFailure name while Status is Error
    public string QuarantineId { get; set; } = "";
    public bool QuarantineFailed { get; set; }
    public bool Unseen { get; set; }                   // DANGER not looked at or dismissed yet: keeps the tray icon red
    public bool Notified { get; set; }                 // its notification reached the notification center

    // Added in 1.5, for the plain-words explanation. Empty in older entries.
    public DateTime? FirstSubmitted { get; set; }      // UTC, when VirusTotal first saw the scanned program
    public int UniqueSources { get; set; }             // how many different senders VirusTotal has seen it from
    public string ThreatName { get; set; } = "";
    public SignatureState Signature { get; set; }
    public string Publisher { get; set; } = "";
    public DateTime? PublisherSince { get; set; }      // start of the signing certificate
    public string Site { get; set; } = "";             // host only, never the full address

    // Added in 1.6: malware rules matched on this PC, without VirusTotal.
    public bool LocalChecked { get; set; }
    public List<string> LocalRules { get; set; } = new();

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
                "NothingInside" or "Missing" or "NotUploaded" => VerdictTier.Skipped,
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
                    case VerdictTier.Suspicious when Total == 0: return Loc.T("Review recommended");   // VirusTotal had no answer, a local rule did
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
                "NoKey" => Loc.T("NOT CHECKED (no API key)"),
                "Error" => Loc.T("NOT CHECKED, will retry"),
                "Failed" => Loc.T("NOT CHECKED"),
                "Incomplete" => Loc.T("Only partly checked"),
                "NothingInside" => Loc.T("No programs inside"),
                "NotUploaded" => Loc.T("Unknown to VirusTotal"),
                "Missing" => Loc.T("File is gone"),
                "" => Loc.T("Unknown"),
                _ => Status
            };
        }
    }
}
