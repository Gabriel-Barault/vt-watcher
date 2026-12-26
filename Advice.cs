namespace VTWatcherApp;

public enum Sign { Good, Neutral, Careful, Bad }

/// <summary>
/// Turns a result into plain words: what it means, what to do and why. It only explains; it never changes the
/// verdict. DANGER always reads as DANGER, and a valid signature alone never earns "probably a false alarm":
/// malware is regularly signed with certificates bought for the purpose.
/// </summary>
public sealed record Advice(ToastKind Kind, string Headline, string Action, List<(Sign Sign, string Text)> Reasons)
{
    public const int NewDays = 14;
    private const int EstablishedDays = 30, FewSources = 10, ManySources = 50;

    public static Advice For(HistoryEntry e)
    {
        var name = e.InnerFile.Length > 0 ? Path.GetFileName(e.InnerFile.Replace('/', '\\')) : e.FileName;
        var why = new List<(Sign, string)>();
        bool disguised = IsDisguised(name);
        if (disguised) why.Add((Sign.Bad, Loc.T("Its name makes it look like a document, but it is a program ({0}). Real documents don't do that.", FileTypes.Ext(name))));

        if (!e.HasTier)
        {
            why.AddRange(Origin(e));
            why.AddRange(Local(e));
            if (e.LocalRules.Count > 0)   // no answer from VirusTotal yet, but this PC already has one
            {
                if (Explain(e) is { } state) why.Add((Sign.Neutral, state));
                return new(ToastKind.Suspicious, Loc.T("Don't open it for now"), Loc.T("It matches a malware rule. Wait for the VirusTotal result, or delete the file if you don't need it."), why);
            }
            var text = Explain(e) ?? Loc.T("Only the number of detections was recorded for this older scan.");
            return e.Status switch
            {
                "Clean" => new(ToastKind.Clean, Loc.T("Nothing suspicious found"), text, why),
                "Malicious" => new(ToastKind.Malicious, Loc.T("Don't open it"), text, why),
                "Pending" => new(ToastKind.Info, Loc.T("Not finished yet"), text + " " + Loc.T("Don't open it before then."), why),
                "NothingInside" => new(ToastKind.Info, Loc.T("Nothing to check"), text, why),
                "Incomplete" => new(ToastKind.NotScanned, Loc.T("Only partly checked"), (e.Locked
                    ? Loc.T("This zip is password-protected, so its contents can't be checked. Malware is often sent this way.") : text)
                    + " " + Loc.T("Open it only if you trust who sent it."), why),
                _ => new(ToastKind.NotScanned, Loc.T("This file was not checked"), text, why)
            };
        }

        int hits = e.EngineHits.Count;
        double? age = e.FirstSubmitted is { } first ? Math.Max(0, (e.Timestamp.ToUniversalTime() - first).TotalDays) : null;
        bool isNew = age < NewDays, rare = e.UniqueSources is > 0 and < FewSources;
        bool established = age >= EstablishedDays && e.UniqueSources >= ManySources;
        var major = VerdictClassifier.MajorHits(e.EngineHits.Select(h => h.EngineName));

        if (e.LocalRules.Count > 0) why.AddRange(Local(e));   // the main reason comes first
        // What the antivirus engines say.
        if (e.Total == 0) why.Add((Sign.Careful, Loc.T("VirusTotal could not check it.")));
        else if (hits == 0) why.Add((Sign.Good, Loc.T("None of the {0} antivirus engines flags it.", e.Total)));
        else
        {
            var bad = e.ResolvedTier is VerdictTier.Malicious || major.Count > 0;
            why.Add((bad ? Sign.Bad : Sign.Careful, Loc.N(hits, "{0} of {1} antivirus engines flags it.", "{0} of {1} antivirus engines flag it.", hits, e.Total)
                + " " + (major.Count > 0 ? Loc.T("Among them: {0}.", string.Join(", ", major.Take(4)))
                    : Loc.T("None of the big names does, and small ones raise more false alarms."))));
        }
        if (e.ThreatName.Length > 0 && hits > 0) why.Add((e.ResolvedTier == VerdictTier.Malicious ? Sign.Bad : Sign.Careful, Loc.T("Name given to the threat: {0}.", e.ThreatName)));
        if (e.LocalRules.Count == 0) why.AddRange(Local(e));
        if (e.VotesMalicious > 0 || e.Reputation < 0) why.Add((Sign.Careful, Loc.T("People on VirusTotal reported it as harmful.")));
        if (e.YaraRuleNames.Count > 0 && e.ResolvedTier != VerdictTier.Clean)
            why.Add((Sign.Careful, Loc.T("It matches detection rules written by researchers: {0}.", string.Join(", ", e.YaraRuleNames.Distinct().Take(3)))));

        // How well known it is.
        if (age is { } days && e.UniqueSources > 0)
        {
            var seen = days < 1 ? Loc.T("VirusTotal first saw it less than a day ago")
                : days < 60 ? Loc.N((int)days, "VirusTotal first saw it {0} day ago", "VirusTotal first saw it {0} days ago", (int)days)
                : Loc.T("VirusTotal has known it since {0}", e.FirstSubmitted!.Value.ToLocalTime().ToString("yyyy-MM-dd"));
            var by = Loc.N(e.UniqueSources, "{0} source has sent it in.", "{0} different sources have sent it in.", e.UniqueSources);
            why.Add((established && e.ResolvedTier != VerdictTier.Malicious ? Sign.Good : isNew ? Sign.Careful : Sign.Neutral,
                seen + ". " + by + (isNew ? " " + Loc.T("New files are the ones antivirus engines miss most.") : "")));
        }
        why.AddRange(Origin(e));

        switch (e.ResolvedTier)
        {
            case VerdictTier.Malicious:
                return new(ToastKind.Malicious, Loc.T("Don't open it"), e.QuarantineId.Length > 0 && Quarantine.Contains(e.QuarantineId)
                    ? Loc.T("It is in quarantine, so it can't do anything. Delete it from there unless you are sure it is a mistake.")
                    : Loc.T("Move it to quarantine or delete it. If you already opened it, run a full scan with Windows Security."), why);

            case VerdictTier.Suspicious:
                if (established && e.LocalRules.Count == 0 && major.Count == 0 && !disguised && e.Signature == SignatureState.Valid && !IsYoung(e))
                    return new(ToastKind.LowConfidence, Loc.T("Probably a false alarm"),
                        Loc.T("It has been around for a while and its publisher is known. Open it only if you got it from the official site."), why);
                if (e.LocalRules.Count > 0)
                    return new(ToastKind.Suspicious, Loc.T("Don't open it"), Loc.T("It matches a malware rule. Delete it, or ask someone you trust before opening it."), why);
                return new(ToastKind.Suspicious, Loc.T("Don't open it for now"), isNew
                    ? Loc.T("It is too new to be sure. Wait a day or two, then use Check again: antivirus engines will know more.")
                    : Loc.T("There are real doubts about this file. Ask someone who knows, or get the program from its official site."), why);

            case VerdictTier.LowConfidence:
                if (disguised || e.Signature == SignatureState.Invalid || isNew && rare)
                    return new(ToastKind.Suspicious, Loc.T("Don't open it for now"),
                        Loc.T("Few engines flag it, but other signs are not reassuring. Wait a day or two, then use Check again."), why);
                return new(ToastKind.LowConfidence, Loc.T("Probably a false alarm"),
                    Loc.T("Open it only if you were expecting it and got it from the official site."), why);

            default:
                if (disguised || e.Signature == SignatureState.Invalid)
                    return new(ToastKind.Suspicious, Loc.T("No detection, but be careful"), Loc.T("Don't open it unless you know exactly what it is."), why);
                if (isNew && rare)
                    return new(ToastKind.LowConfidence, Loc.T("Nothing found, but it is very new"),
                        Loc.T("Open it only if you trust where it came from. If you can wait, use Check again in a day or two."), why);
                return new(ToastKind.Clean, Loc.T("Nothing suspicious found"), Loc.T("You can open it if you were expecting this file."), why);
        }
    }

    /// <summary>
    /// For notifications: the one or two strongest reasons, in full sentences. Scores, tags and rule names stay out.
    /// </summary>
    public static string Brief(HistoryEntry e)
    {
        int hits = e.EngineHits.Count;
        if (e.HasTier && e.ResolvedTier == VerdictTier.Clean) return Loc.T("None of the {0} antivirus engines flags it.", e.Total);
        var why = new List<string>();
        if (hits > 0)
        {
            var major = VerdictClassifier.MajorHits(e.EngineHits.Select(h => h.EngineName));
            why.Add(Loc.N(hits, "{0} of {1} antivirus engines flags it.", "{0} of {1} antivirus engines flag it.", hits, e.Total)
                + (major.Count > 0 ? " " + Loc.T("Among them: {0}.", string.Join(", ", major.Take(2))) : ""));
        }
        if (e.LocalRules.Count > 0) why.Add(YaraNames.Explain(e.LocalRules).First());
        else if (e.YaraRuleNames.Count > 0) why.Add(Loc.T("It matches a rule for suspicious files."));
        if (e.VotesMalicious > 0 || e.Reputation < 0) why.Add(Loc.T("People on VirusTotal reported it as harmful."));
        if (why.Count == 0 && e.Total == 0) why.Add(Loc.T("VirusTotal could not check it."));
        return string.Join(" ", why.Take(2));
    }

    private static IEnumerable<(Sign, string)> Local(HistoryEntry e)
    {
        foreach (var text in YaraNames.Explain(e.LocalRules)) yield return (e.ResolvedTier == VerdictTier.Malicious ? Sign.Bad : Sign.Careful, text);
        // Never a good sign: the rules know old malware, not everything.
        if (e.LocalChecked && e.LocalRules.Count == 0) yield return (Sign.Neutral, Loc.T("It matches none of the malware rules on this PC."));
    }

    public static bool IsYoung(HistoryEntry e) => e.PublisherSince is { } since && (e.Timestamp - since).TotalDays < EstablishedDays;

    private static IEnumerable<(Sign, string)> Origin(HistoryEntry e)
    {
        switch (e.Signature)
        {
            case SignatureState.Valid when IsYoung(e):
                yield return (Sign.Careful, Loc.T("Signed by {0}, with a certificate that is less than a month old. Check that this is really who makes the program.", e.Publisher));
                break;
            case SignatureState.Valid:
                yield return (e.ResolvedTier == VerdictTier.Malicious ? Sign.Neutral : Sign.Good, Loc.T("Signed by {0}. Check that this is really who makes the program.", e.Publisher));
                break;
            case SignatureState.Invalid:
                yield return (Sign.Bad, Loc.T("Its digital signature is not valid: the file was changed, or the signer is not trusted."));
                break;
            case SignatureState.None:
                yield return (Sign.Neutral, Loc.T("It is not signed, so nothing proves who made it.")
                    + (e.ResolvedTier is VerdictTier.Malicious or VerdictTier.Suspicious ? "" : " " + Loc.T("That is common for small free programs.")));
                break;
        }
        if (e.Site.Length > 0) yield return (Sign.Neutral, Loc.T("Downloaded from {0}.", e.Site));
    }

    /// <summary>"invoice.pdf.exe", or invisible characters that reverse part of the name on screen.</summary>
    public static bool IsDisguised(string name)
    {
        if (name.Any(c => c is '\u202A' or '\u202B' or '\u202D' or '\u202E' or '\u2066' or '\u2067' or '\u2068')) return true;
        if (!FileTypes.IsRunnable(name) || FileTypes.Ext(name) == ".lnk") return false;   // a shortcut to a document is normally "report.pdf.lnk"
        var inner = Path.GetExtension(Path.GetFileNameWithoutExtension(name).TrimEnd()).ToLowerInvariant();
        return inner is ".pdf" or ".doc" or ".docx" or ".xls" or ".xlsx" or ".ppt" or ".pptx" or ".txt" or ".rtf" or ".jpg" or ".jpeg" or ".png" or ".gif" or ".mp3" or ".mp4";
    }

    /// <summary>What happened and what comes next, for scans without a verdict.</summary>
    public static string? Explain(HistoryEntry e) => e.Status switch
    {
        "Error" or "NoKey" => TrayAppContext.FailureText(Enum.TryParse<VtFailure>(e.Failure, out var f) ? f : VtFailure.NoKey),
        "Failed" => Loc.T("VirusTotal gave no usable answer. Use Check again to retry."),
        "Pending" => Loc.T("VirusTotal is still analyzing it. The result will appear here by itself."),
        "TooLarge" => Loc.T("The file is over VirusTotal's 650 MB limit."),
        "Incomplete" => Loc.T("Nothing bad was found in what could be checked."),
        "NothingInside" => Loc.T("The zip contains no programs or scripts to check."),
        "NotUploaded" => Loc.T("VirusTotal has never seen this file, and you chose not to upload it."),
        "Missing" => Loc.T("The file was moved or deleted before it could be checked."),
        _ => null
    };
}
