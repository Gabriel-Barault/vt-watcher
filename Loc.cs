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

    /// <summary>Same number and date formats on every PC. Call first thing in Main.</summary>
    public static void FixFormats()
    {
        var c = System.Globalization.CultureInfo.InvariantCulture;
        System.Globalization.CultureInfo.DefaultThreadCurrentCulture = System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = c;
        System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.CurrentUICulture = c;
    }

    // Asked from Windows directly: FixFormats hides the user's language from CultureInfo.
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
        ["Include subfolders (catches exes extracted from zip files)"] =
            "Inclure les sous-dossiers (détecte aussi les .exe extraits d'un fichier zip)",
        ["File types to scan"] = "Types de fichiers à analyser",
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
        ["Clear History"] = "Effacer l'historique",
        ["Clear all scan history?"] = "Effacer tout l'historique des analyses\u00A0?",
        ["No scans yet"] = "Aucune analyse pour l'instant",

        // results in the history list
        ["Clean ({0}/{1})"] = "Rien à signaler ({0}/{1})",
        ["Low confidence ({0}/{1})"] = "Alerte peu fiable ({0}/{1})",
        ["Review recommended ({0}/{1})"] = "À vérifier ({0}/{1})",
        ["DANGER ({0}/{1})"] = "DANGER ({0}/{1})",
        ["Too large to scan"] = "Trop volumineux",
        ["Scan pending"] = "Analyse en attente",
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
        ["Review recommended: {0}"] = "À vérifier\u00A0: {0}",
        ["DANGER: {0}"] = "DANGER\u00A0: {0}",
        // Order given first: Windows cuts toast text at 255 characters and vendor lists can be long.
        ["DO NOT RUN IT."] = "NE L'OUVREZ PAS.",
        ["Add your VirusTotal API key in Settings to scan downloaded files."] =
            "Ajoutez votre clé API VirusTotal dans les Paramètres pour analyser les fichiers téléchargés.",
        ["{0} scan pending"] = "Analyse en attente\u00A0: {0}",

        // startup / crash dialogs
        ["VT Watcher hit an unexpected error and recovered:\n\n{0}\n\nDetails were saved to the log file."] =
            "VT Watcher a rencontré une erreur inattendue, mais continue de fonctionner\u00A0:\n\n{0}\n\nLes détails sont dans le journal.",
        ["VT Watcher - Error"] = "VT Watcher - Erreur",

        // 1.1
        ["Quarantine..."] = "Quarantaine...",
        [".exe, .msi, .scr  (programs, always scanned)"] = ".exe, .msi, .scr  (programmes, toujours analysés)",
        [".bat, .cmd, .ps1, .vbs, .js, .lnk  (scripts and shortcuts, not in subfolders)"] = ".bat, .cmd, .ps1, .vbs, .js, .lnk  (scripts et raccourcis, hors sous-dossiers)",
        [".iso  (disc images)"] = ".iso  (images disque)",
        [".zip  (checks the programs inside)"] = ".zip  (analyse les programmes qu'il contient)",
        ["Quarantine dangerous files"] = "Mettre les fichiers dangereux en quarantaine",
        ["Moves files rated DANGER to a safe place where they can't run."] = "Déplace les fichiers classés DANGER là où ils ne peuvent pas s'exécuter.",
        ["Right-click menu"] = "Menu du clic droit",
        ["Adds \"Scan with VT Watcher\" to files in Explorer."] = "Ajoute «\u00A0Analyser avec VT Watcher\u00A0» aux fichiers dans l'Explorateur.",
        ["Scan with VT Watcher"] = "Analyser avec VT Watcher",
        ["Folder to watch not found"] = "Dossier à surveiller introuvable",
        ["API key rejected"] = "Clé API refusée",
        ["{0} file waiting"] = "{0} fichier en attente",
        ["{0} files waiting"] = "{0} fichiers en attente",
        ["Not checked"] = "Non analysés",
        ["Check again"] = "Réanalyser",
        ["Move to quarantine"] = "Mettre en quarantaine",
        ["NOT CHECKED (no API key)"] = "NON ANALYSÉ (pas de clé API)",
        ["NOT CHECKED, will retry"] = "NON ANALYSÉ, nouvel essai prévu",
        ["NOT CHECKED"] = "NON ANALYSÉ",
        ["Only partly checked"] = "Analyse partielle",
        ["No programs inside"] = "Aucun programme",
        ["Unknown to VirusTotal"] = "Inconnu de VirusTotal",
        ["File is gone"] = "Fichier disparu",
        ["In quarantine: it can't run."] = "En quarantaine\u00A0: il ne peut pas s'exécuter.",
        ["It could NOT be moved to quarantine and is still in its folder."] = "Il n'a PAS pu être mis en quarantaine et se trouve toujours dans son dossier.",
        ["This zip is password-protected, so its contents can't be checked. Malware is often sent this way."] = "Ce zip est protégé par un mot de passe\u00A0: son contenu ne peut pas être analysé. Les virus sont souvent envoyés ainsi.",
        ["Not everything could be checked. Items skipped: {0}"] = "Tout n'a pas pu être analysé. Éléments ignorés\u00A0: {0}",
        ["VirusTotal gave no usable answer. Use Check again to retry."] = "VirusTotal n'a pas donné de réponse exploitable. Utilisez «\u00A0Réanalyser\u00A0» pour réessayer.",
        ["VirusTotal is still analyzing it. The result will appear here by itself."] = "VirusTotal n'a pas encore terminé. Le résultat s'affichera ici automatiquement.",
        ["The file is over VirusTotal's 650 MB limit."] = "Le fichier dépasse la limite de 650 Mo de VirusTotal.",
        ["Nothing bad was found in what could be checked."] = "Rien de dangereux dans ce qui a pu être analysé.",
        ["The zip contains no programs or scripts to check."] = "Le fichier zip ne contient ni programme ni script à analyser.",
        ["VirusTotal has never seen this file, and you chose not to upload it."] = "VirusTotal ne connaît pas ce fichier et vous avez choisi de ne pas l'envoyer.",
        ["The file was moved or deleted before it could be checked."] = "Le fichier a été déplacé ou supprimé avant l'analyse.",
        ["Could not move {0} to quarantine. Close it if it is open, then try again."] = "Impossible de mettre {0} en quarantaine. Fermez-le s'il est ouvert, puis réessayez.",
        ["VT Watcher - Quarantine"] = "VT Watcher - Quarantaine",
        ["Quarantine"] = "Quarantaine",
        ["Files kept here can't run"] = "Les fichiers placés ici ne peuvent pas s'exécuter",
        ["Restore..."] = "Restaurer...",
        ["Delete permanently..."] = "Supprimer définitivement...",
        ["MOVED"] = "DATE",
        ["CAME FROM"] = "PROVENANCE",
        ["Nothing in quarantine"] = "Aucun fichier en quarantaine",
        ["Restore {0}?"] = "Restaurer {0}\u00A0?",
        ["It was flagged as dangerous. Restore it only if you are sure it is safe.\n\nIt goes back to:\n{0}"] = "Ce fichier a été signalé. Ne le restaurez que si vous êtes sûr qu'il est sans danger.\n\nIl retournera dans\u00A0:\n{0}",
        ["Restore file"] = "Restaurer le fichier",
        ["Keep in quarantine"] = "Garder en quarantaine",
        ["Could not restore {0}"] = "Impossible de restaurer {0}",
        ["Delete {0} permanently?"] = "Supprimer définitivement {0}\u00A0?",
        ["This can't be undone."] = "Cette action est irréversible.",
        ["Delete file"] = "Supprimer le fichier",
        ["Could not delete {0}"] = "Impossible de supprimer {0}",
        ["Moved to quarantine, so it can't run."] = "Mis en quarantaine\u00A0: il ne peut pas s'exécuter.",
        ["DO NOT RUN IT. It could not be moved to quarantine."] = "NE L'OUVREZ PAS. Il n'a pas pu être mis en quarantaine.",
        ["Only partly checked: {0}"] = "Analyse partielle\u00A0: {0}",
        ["Some of it could not be checked. Be careful before opening it."] = "Une partie n'a pas pu être analysée. Soyez prudent avant de l'ouvrir.",
        ["NOT CHECKED: {0}"] = "NON ANALYSÉ\u00A0: {0}",
        ["{0} files NOT CHECKED"] = "{0} fichiers NON ANALYSÉS",
        ["VirusTotal rejected the API key. Check it in Settings."] = "VirusTotal a refusé la clé API. Vérifiez-la dans les Paramètres.",
        ["VirusTotal can't be reached. It will be checked when the connection is back."] = "VirusTotal est injoignable. L'analyse se fera au retour de la connexion.",
        ["The VirusTotal request limit is used up. It will be checked later by itself."] = "La limite de requêtes VirusTotal est atteinte. L'analyse se fera plus tard automatiquement.",
        ["Another program is using the file. It will be tried again."] = "Un autre programme utilise le fichier. Un nouvel essai aura lieu.",
        ["VirusTotal had a problem. It will be tried again."] = "VirusTotal a rencontré un problème. Un nouvel essai aura lieu.",
        ["Upload and scan"] = "Envoyer et analyser",
        ["Don't upload"] = "Ne pas envoyer",
        ["VirusTotal doesn't know {0}"] = "VirusTotal ne connaît pas {0}",
        ["To scan it, it has to be uploaded. Uploaded files can be seen by VirusTotal's partners and customers, so don't upload private documents."] = "Pour l'analyser, il faut l'envoyer. Les partenaires et clients de VirusTotal peuvent voir les fichiers envoyés\u00A0: n'envoyez pas de documents privés.",
        ["VT Watcher {0} is available"] = "VT Watcher {0} est disponible",
        ["VirusTotal needs more time. You'll be told when the result is in."] = "VirusTotal a besoin de plus de temps. Vous serez averti du résultat.",
        ["Scanning {0}"] = "Analyse de {0}",
        ["You'll be told when the result is in."] = "Vous serez averti du résultat.",

        // 1.2
        ["Folders to watch"] = "Dossiers à surveiller",
        ["Remove"] = "Retirer",
        ["Add folder..."] = "Ajouter un dossier...",
        ["Start with Windows"] = "Démarrer avec Windows",
        ["Runs quietly in the tray when you log in."] = "S'exécute discrètement dans la zone de notification à l'ouverture de session.",
        ["Checking the key..."] = "Vérification de la clé...",
        ["VirusTotal doesn't accept this API key. Copy it again from your VirusTotal profile and paste the whole key."] = "VirusTotal n'accepte pas cette clé API. Copiez-la à nouveau depuis votre profil VirusTotal et collez la clé entière.",
        ["VirusTotal can't be reached right now, so the key could not be checked. It is saved anyway."] = "VirusTotal est injoignable pour le moment\u00A0: la clé n'a pas pu être vérifiée. Elle est quand même enregistrée.",
        ["DANGER found, open the scan history"] = "DANGER détecté, ouvrez l'historique",
        ["Still checking {0}"] = "Analyse en cours\u00A0: {0}",
        ["Still checking {0} files"] = "Analyse en cours\u00A0: {0} fichiers",
        ["VirusTotal hasn't seen this before, so it takes a few minutes. Don't open it until you get the result."] = "VirusTotal ne connaît pas encore ce contenu\u00A0: l'analyse prend quelques minutes. N'ouvrez rien avant le résultat.",
        ["A folder is not being watched"] = "Un dossier n'est pas surveillé",
        ["{0} can't be found. Check it in Settings."] = "{0} est introuvable. Vérifiez-le dans les Paramètres.",

        // 1.2
        ["VirusTotal report"] = "Rapport VirusTotal",

        // 1.2
        ["Update now"] = "Mettre à jour",
        ["Open the download page"] = "Ouvrir la page de téléchargement",
        ["What's new"] = "Nouveautés",
        ["Later"] = "Plus tard",
        ["You have version {0}. The app closes for a moment and starts again. Your settings and history are kept."] = "Vous avez la version {0}. L'application se ferme un instant puis redémarre. Vos paramètres et l'historique sont conservés.",
        ["Downloading version {0}..."] = "Téléchargement de la version {0}...",
        ["The update was not installed"] = "La mise à jour n'a pas été installée",
        ["Nothing was changed. You can try again later."] = "Rien n'a été modifié. Vous pourrez réessayer plus tard.",
        ["VT Watcher is up to date"] = "VT Watcher est à jour",
        ["You have the latest version, {0}."] = "Vous avez la dernière version, {0}.",
        ["Update to version {0}..."] = "Mettre à jour vers la version {0}...",
        ["Check for updates..."] = "Rechercher des mises à jour...",
        ["Click to update."] = "Cliquez pour mettre à jour.",
        ["Could not check for updates"] = "Impossible de rechercher des mises à jour",
        ["GitHub can't be reached right now. Try again later."] = "GitHub est injoignable pour le moment. Réessayez plus tard.",
        ["Updated to version {0}."] = "Mis à jour vers la version {0}.",

        // explanation of a result
        ["VT Watcher - Result"] = "VT Watcher - Résultat",
        ["What to do"] = "Que faire",
        ["Why"] = "Pourquoi",
        ["Explain result"] = "Expliquer",
        ["Open quarantine"] = "Ouvrir la quarantaine",
        ["Checking..."] = "Analyse en cours...",
        ["Good sign"] = "Bon signe",
        ["Be careful"] = "Attention",
        ["Bad sign"] = "Mauvais signe",
        ["Information"] = "Information",
        ["Be careful: {0}"] = "Attention\u00A0: {0}",
        ["Its name makes it look like a document, but it is a program ({0}). Real documents don't do that."] = "Son nom le fait passer pour un document, mais c'est un programme ({0}). Un vrai document ne fait pas ça.",
        ["Only the number of detections was recorded for this older scan."] = "Seul le nombre de détections a été enregistré pour cette ancienne analyse.",
        ["Nothing suspicious found"] = "Rien de suspect",
        ["Don't open it"] = "Ne l'ouvrez pas",
        ["Not finished yet"] = "Pas encore terminé",
        ["Don't open it before then."] = "Ne l'ouvrez pas avant.",
        ["Nothing to check"] = "Rien à analyser",
        ["Open it only if you trust who sent it."] = "Ne l'ouvrez que si vous faites confiance à l'expéditeur.",
        ["This file was not checked"] = "Ce fichier n'a pas été analysé",
        ["None of the {0} antivirus engines flags it."] = "Aucun des {0} antivirus ne le signale.",
        ["{0} of {1} antivirus engines flags it."] = "{0} antivirus sur {1} le signale.",
        ["{0} of {1} antivirus engines flag it."] = "{0} antivirus sur {1} le signalent.",
        ["Among them: {0}."] = "Parmi eux\u00A0: {0}.",
        ["None of the big names does, and small ones raise more false alarms."] = "Aucun grand éditeur n'en fait partie, et les petits se trompent plus souvent.",
        ["Name given to the threat: {0}."] = "Nom donné à la menace\u00A0: {0}.",
        ["People on VirusTotal reported it as harmful."] = "Des utilisateurs de VirusTotal l'ont signalé comme dangereux.",
        ["It matches detection rules written by researchers: {0}."] = "Il correspond à des règles de détection écrites par des chercheurs\u00A0: {0}.",
        ["VirusTotal first saw it less than a day ago"] = "VirusTotal l'a vu pour la première fois il y a moins d'un jour",
        ["VirusTotal first saw it {0} day ago"] = "VirusTotal l'a vu pour la première fois il y a {0} jour",
        ["VirusTotal first saw it {0} days ago"] = "VirusTotal l'a vu pour la première fois il y a {0} jours",
        ["VirusTotal has known it since {0}"] = "VirusTotal le connaît depuis le {0}",
        ["{0} source has sent it in."] = "{0} source l'a envoyé.",
        ["{0} different sources have sent it in."] = "{0} sources différentes l'ont envoyé.",
        ["New files are the ones antivirus engines miss most."] = "Ce sont les fichiers récents que les antivirus ratent le plus.",
        ["It is in quarantine, so it can't do anything. Delete it from there unless you are sure it is a mistake."] = "Il est en quarantaine et ne peut rien faire. Supprimez-le, sauf si vous êtes sûr qu'il s'agit d'une erreur.",
        ["Move it to quarantine or delete it. If you already opened it, run a full scan with Windows Security."] = "Mettez-le en quarantaine ou supprimez-le. Si vous l'avez déjà ouvert, lancez une analyse complète avec Sécurité Windows.",
        ["Probably a false alarm"] = "Probablement une fausse alerte",
        ["It has been around for a while and its publisher is known. Open it only if you got it from the official site."] = "Il existe depuis un moment et son éditeur est identifié. Ne l'ouvrez que s'il vient du site officiel.",
        ["Don't open it for now"] = "Ne l'ouvrez pas pour l'instant",
        ["It is too new to be sure. Wait a day or two, then use Check again: antivirus engines will know more."] = "Il est trop récent pour en être sûr. Attendez un jour ou deux, puis utilisez «\u00A0Réanalyser\u00A0»\u00A0: les antivirus en sauront plus.",
        ["There are real doubts about this file. Ask someone who knows, or get the program from its official site."] = "Ce fichier est vraiment douteux. Demandez à quelqu'un qui s'y connaît, ou téléchargez le programme sur son site officiel.",
        ["Few engines flag it, but other signs are not reassuring. Wait a day or two, then use Check again."] = "Peu d'antivirus le signalent, mais d'autres signes ne sont pas rassurants. Attendez un jour ou deux, puis utilisez «\u00A0Réanalyser\u00A0».",
        ["Open it only if you were expecting it and got it from the official site."] = "Ne l'ouvrez que si vous l'attendiez et qu'il vient du site officiel.",
        ["No detection, but be careful"] = "Aucune détection, mais attention",
        ["Don't open it unless you know exactly what it is."] = "Ne l'ouvrez pas, sauf si vous savez exactement ce que c'est.",
        ["Nothing found, but it is very new"] = "Rien trouvé, mais il est très récent",
        ["Open it only if you trust where it came from. If you can wait, use Check again in a day or two."] = "Ne l'ouvrez que si vous faites confiance à sa provenance. Si vous pouvez attendre, utilisez «\u00A0Réanalyser\u00A0» dans un jour ou deux.",
        ["You can open it if you were expecting this file."] = "Vous pouvez l'ouvrir si vous attendiez ce fichier.",
        ["Signed by {0}, with a certificate that is less than a month old. Check that this is really who makes the program."] = "Signé par {0}, avec un certificat de moins d'un mois. Vérifiez qu'il s'agit bien de l'auteur du programme.",
        ["Signed by {0}. Check that this is really who makes the program."] = "Signé par {0}. Vérifiez qu'il s'agit bien de l'auteur du programme.",
        ["Its digital signature is not valid: the file was changed, or the signer is not trusted."] = "Sa signature numérique n'est pas valide\u00A0: le fichier a été modifié, ou le signataire n'est pas reconnu.",
        ["It is not signed, so nothing proves who made it."] = "Il n'est pas signé\u00A0: rien ne prouve qui l'a créé.",
        ["That is common for small free programs."] = "C'est courant pour les petits programmes gratuits.",
        ["Downloaded from {0}."] = "Téléchargé depuis {0}.",
        ["This scan was made by an older version. Use Check again for the full explanation."] = "Cette analyse vient d'une ancienne version. Utilisez «\u00A0Réanalyser\u00A0» pour l'explication complète.",

        // malware rules on this PC
        ["Review recommended"] = "À vérifier",
        ["VirusTotal has no result"] = "Aucun résultat de VirusTotal",
        ["{0} malware rule matched on this PC"] = "{0} règle antimalware correspondante sur ce PC",
        ["{0} malware rules matched on this PC"] = "{0} règles antimalware correspondantes sur ce PC",
        ["It matches a malware rule. Wait for the VirusTotal result, or delete the file if you don't need it."] = "Il correspond à une règle antimalware. Attendez le résultat de VirusTotal, ou supprimez le fichier si vous n'en avez pas besoin.",
        ["VirusTotal could not check it."] = "VirusTotal n'a pas pu l'analyser.",
        ["It matches none of the malware rules on this PC."] = "Il ne correspond à aucune des règles antimalware de ce PC.",
        ["Don't open {0} for now"] = "N'ouvrez pas {0} pour l'instant",
        ["VirusTotal has not answered yet."] = "VirusTotal n'a pas encore répondu.",
        ["It looks like known malware: {0}."] = "Il ressemble à un malware connu\u00A0: {0}.",
        ["It looks like a tool that hackers use: {0}."] = "Il ressemble à un outil utilisé par des pirates\u00A0: {0}.",
        ["It matches a rule for suspicious files: {0}."] = "Il correspond à une règle visant les fichiers suspects\u00A0: {0}.",
        ["Malware rules on this PC"] = "Règles antimalware sur ce PC",
        ["Also compares files with YARA Forge rules, even offline."] = "Compare aussi les fichiers aux règles YARA Forge, même hors ligne.",
        ["Update rules"] = "Mettre à jour",
        ["Download now"] = "Télécharger",
        ["Downloading the rules..."] = "Téléchargement des règles...",
        ["{0} rules, version of {1}"] = "{0} règles, version du {1}",
        ["{0} rules from {1}. The update failed, it will be tried again."] = "{0} règles du {1}. La mise à jour a échoué, nouvel essai plus tard.",
        ["The download failed. It will be tried again."] = "Le téléchargement a échoué. Nouvel essai plus tard.",
        ["Not downloaded yet"] = "Pas encore téléchargées",
        ["It matches a malware rule. Delete it, or ask someone you trust before opening it."] = "Il correspond à une règle antimalware. Supprimez-le, ou demandez à une personne de confiance avant de l'ouvrir.",

        // history: the selected scan at a glance
        ["Antivirus"] = "Antivirus",
        ["No result"] = "Aucun résultat",
        ["{0} of {1} flag it"] = "{0} alerte(s) sur {1}",
        ["Malware rules"] = "Règles",
        ["{0} match"] = "{0} correspondance",
        ["{0} matches"] = "{0} correspondances",
        ["No match"] = "Aucune",
        ["Today"] = "Aujourd'hui",
        ["{0} day ago"] = "Il y a {0} jour",
        ["{0} days ago"] = "Il y a {0} jours",
        ["First seen"] = "Vu depuis",
        ["Signed by"] = "Signé par",
        ["{0}, with a certificate less than a month old"] = "{0}, avec un certificat de moins d'un mois",
        ["Not valid"] = "Non valide",
        ["Nobody"] = "Personne",
        ["User reports"] = "Signalements",
        ["{0} says harmful"] = "{0} défavorable",
        ["{0} say harmful"] = "{0} défavorables",
        ["Bad reputation"] = "Mauvaise réputation",
        ["None"] = "Aucun",
        ["Select a scan to see its result here."] = "Sélectionnez une analyse pour voir son résultat ici.",
        ["It matches a rule for suspicious files."] = "Il correspond à une règle visant les fichiers suspects.",
    };
}
