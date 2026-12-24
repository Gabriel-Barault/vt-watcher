using System.Runtime.InteropServices;

namespace VTWatcherApp;

public enum AppLanguage { System, English, French }

/// <summary>
/// UI language. The English text is the key, so a missing translation falls back to English instead of
/// breaking. To add text: write Loc.T("English") at the call site and add the French line below.
/// The log file stays in English on purpose.
/// </summary>
public static class Loc
{
    public static AppLanguage Mode { get; private set; } = AppLanguage.System;
    public static bool IsFrench { get; private set; }
    public static event Action? Changed;

    // CultureInfo is useless here: the app is built with InvariantGlobalization.
    [DllImport("kernel32.dll")]
    private static extern ushort GetUserDefaultUILanguage();

    public static void SetMode(AppLanguage mode)
    {
        Mode = mode;
        const int primaryFrench = 0x0C;   // low 10 bits = language, whatever the country
        bool french = mode == AppLanguage.French
            || (mode == AppLanguage.System && (GetUserDefaultUILanguage() & 0x3FF) == primaryFrench);
        if (french == IsFrench) return;
        IsFrench = french;
        Changed?.Invoke();
    }

    public static string T(string english) => IsFrench && Fr.TryGetValue(english, out var s) ? s : english;
    public static string T(string english, params object[] args) => string.Format(T(english), args);

    /// <summary>Singular/plural. French treats 0 as singular.</summary>
    public static string N(int n, string one, string many, params object[] args) =>
        T(n == 1 || (IsFrench && n == 0) ? one : many, args);

    /// <summary>Sets a control's text now and again whenever the language changes.</summary>
    public static void Bind(Control c, string english)
    {
        void Apply() => c.Text = c.Tag as string == TextRole.Caps ? T(english).ToUpperInvariant() : T(english);
        Changed += Apply;
        c.Disposed += (s, e) => Changed -= Apply;
        Apply();
    }

    // \u00A0 = the non-breaking space French puts before : ? and inside quotes.
    private static readonly Dictionary<string, string> Fr = new()
    {
        // tray menu
        ["Settings..."] = "Paramètres...",
        ["Scan History..."] = "Historique des analyses...",
        ["Open Log"] = "Ouvrir le journal",
        ["Exit"] = "Quitter",

        // settings window
        ["VT Watcher - Settings"] = "VT Watcher - Paramètres",
        ["Automatic VirusTotal scanning"] = "Analyse automatique avec VirusTotal",
        ["VirusTotal API key"] = "Clé API VirusTotal",
        ["1.  Create a free VirusTotal account"] = "1.  Créez un compte VirusTotal gratuit",
        ["2.  Open your profile menu (top-right), choose \"API Key\", copy it and paste it below:"] =
            "2.  Dans le menu du profil (en haut à droite), choisissez «\u00A0API Key\u00A0», puis collez la clé ici\u00A0:",
        ["Show key"] = "Afficher la clé",
        ["Monitoring"] = "Surveillance",
        ["Folder to watch"] = "Dossier à surveiller",
        ["Browse..."] = "Parcourir...",
        ["Include subfolders (catches exes extracted from zip files)"] =
            "Inclure les sous-dossiers (détecte aussi les .exe extraits d'un fichier zip)",
        ["File types to scan"] = "Types de fichiers à analyser",
        [".exe  (programs, always scanned)"] = ".exe  (programmes, toujours analysés)",
        [".msi  (installers)"] = ".msi  (programmes d'installation)",
        ["Appearance"] = "Apparence",
        ["System follows your Windows app mode."] = "Système\u00A0: suit le mode de Windows.",
        ["System"] = "Système",
        ["Light"] = "Clair",
        ["Dark"] = "Sombre",
        ["Language"] = "Langue",
        ["System follows your Windows language."] = "Système\u00A0: suit la langue de Windows.",
        ["Test Notification"] = "Tester la notification",
        ["Cancel"] = "Annuler",
        ["Save"] = "Enregistrer",
        ["Active and scanning"] = "Actif, surveillance en cours",
        ["Not configured - scanning paused"] = "Non configuré, analyse en pause",
        ["Please paste your VirusTotal API key before saving."] = "Collez votre clé API VirusTotal avant d'enregistrer.",
        ["API key required"] = "Clé API requise",
        ["VT Watcher test"] = "Test de VT Watcher",
        ["If you can see this, notifications are working."] = "Si vous voyez ce message, les notifications fonctionnent.",

        // history window
        ["VT Watcher - Scan History"] = "VT Watcher - Historique des analyses",
        ["Scan History"] = "Historique des analyses",
        ["Your last 100 VirusTotal scans"] = "Vos 100 dernières analyses VirusTotal",
        ["Total scans"] = "Analyses",
        ["Clean"] = "Rien à signaler",
        ["Flagged (any tier)"] = "Signalés (tous niveaux)",
        ["SCANNED"] = "DATE",
        ["FILE"] = "FICHIER",
        ["RESULT"] = "RÉSULTAT",
        ["Open VirusTotal Report"] = "Ouvrir le rapport VirusTotal",
        ["Refresh"] = "Actualiser",
        ["Clear History"] = "Effacer l'historique",
        ["Clear all scan history?"] = "Effacer tout l'historique des analyses\u00A0?",
        ["No scans yet"] = "Aucune analyse pour l'instant",
        ["Select a scan above to see why it got its verdict (engine hits, community score, tags, YARA)."] =
            "Sélectionnez une analyse ci-dessus pour comprendre son résultat (antivirus, score de la communauté, étiquettes, YARA).",
        ["Scanned before verdict tiers existed: only the engine counts were recorded (no community data)."] =
            "Analyse antérieure aux niveaux de résultat\u00A0: seul le nombre d'antivirus a été enregistré.",
        ["Why: {0}"] = "Pourquoi\u00A0: {0}",
        ["Engine hits: {0}"] = "Antivirus ayant réagi\u00A0: {0}",
        ["Community: score {0}, votes {1} malicious / {2} harmless"] =
            "Communauté\u00A0: score {0}, votes\u00A0: {1} malveillant / {2} inoffensif",
        ["Tags: {0}"] = "Étiquettes\u00A0: {0}",
        ["YARA: {0}"] = "YARA\u00A0: {0}",
        ["none"] = "aucun",

        // results in the history list
        ["Clean ({0}/{1})"] = "Rien à signaler ({0}/{1})",
        ["Low confidence ({0}/{1})"] = "Alerte peu fiable ({0}/{1})",
        ["Review recommended ({0}/{1})"] = "À vérifier ({0}/{1})",
        ["DANGER ({0}/{1})"] = "DANGER ({0}/{1})",
        ["Too large to scan"] = "Trop volumineux",
        ["Scan pending"] = "Analyse en attente",
        ["Skipped (no API key)"] = "Ignoré (pas de clé API)",
        ["Error"] = "Erreur",
        ["Unknown"] = "Inconnu",

        // reasons
        ["0/{0} engines flagged"] = "Aucun antivirus sur {0} ne signale ce fichier",
        ["1/{0} engines flagged"] = "1 antivirus sur {0} signale ce fichier",
        ["{1}/{0} engines flagged"] = "{1} antivirus sur {0} signalent ce fichier",
        [", including {0} major vendor ({1})"] = ", dont {0} grand éditeur ({1})",
        [", including {0} major vendors ({1})"] = ", dont {0} grands éditeurs ({1})",
        [" (0 from major vendors)"] = " (aucun grand éditeur)",
        ["Community score {0}"] = "Score de la communauté\u00A0: {0}",
        ["{0} malicious community vote"] = "{0} vote «\u00A0malveillant\u00A0»",
        ["{0} malicious community votes"] = "{0} votes «\u00A0malveillant\u00A0»",
        ["{0} crowdsourced YARA match"] = "{0} règle YARA correspondante",
        ["{0} crowdsourced YARA matches"] = "{0} règles YARA correspondantes",
        ["{0} cautionary tag ({1})"] = "{0} étiquette à surveiller ({1})",
        ["{0} cautionary tags ({1})"] = "{0} étiquettes à surveiller ({1})",

        // toasts
        ["Settings saved. Watching is active."] = "Paramètres enregistrés. La surveillance est active.",
        ["Clean: {0}"] = "Rien à signaler\u00A0: {0}",
        ["Low-confidence flag: {0}"] = "Alerte peu fiable\u00A0: {0}",
        ["{0}. Likely a false positive, but you can review the report."] =
            "{0}. Probablement une fausse alerte, mais vous pouvez consulter le rapport.",
        ["Review recommended: {0}"] = "À vérifier\u00A0: {0}",
        ["{0}. Worth a manual look before running."] = "{0}. À vérifier avant de l'ouvrir.",
        ["DANGER: {0}"] = "DANGER\u00A0: {0}",
        // Order given first: Windows cuts toast text at 255 characters and vendor lists can be long.
        ["DO NOT RUN IT. {0}."] = "NE L'OUVREZ PAS. {0}.",
        ["VT Watcher not configured"] = "VT Watcher n'est pas configuré",
        ["Add your VirusTotal API key in Settings to scan downloaded files."] =
            "Ajoutez votre clé API VirusTotal dans les Paramètres pour analyser les fichiers téléchargés.",
        ["Can't auto-scan {0}"] = "Analyse impossible\u00A0: {0}",
        ["File exceeds the 32MB free API limit. Scan it manually at virustotal.com."] =
            "Le fichier dépasse la limite gratuite de 32 Mo. Analysez-le vous-même sur virustotal.com.",
        ["{0} scan pending"] = "Analyse en attente\u00A0: {0}",
        ["VirusTotal is still analyzing it. Check back on the site."] =
            "VirusTotal n'a pas encore terminé. Consultez le résultat plus tard sur le site.",

        // startup / crash dialogs
        ["VT Watcher is already running (check your system tray)."] =
            "VT Watcher est déjà en cours d'exécution (icône près de l'horloge).",
        ["VT Watcher hit an unexpected error and recovered:\n\n{0}\n\nDetails were saved to the log file."] =
            "VT Watcher a rencontré une erreur inattendue, mais continue de fonctionner\u00A0:\n\n{0}\n\nLes détails sont dans le journal.",
        ["VT Watcher - Error"] = "VT Watcher - Erreur",
    };
}
