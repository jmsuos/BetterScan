namespace BetterScan.Core;

/// <summary>Eenvoudige bestandsheuristiek met weinig valse meldingen.</summary>
public static class FileHeuristics
{
    private const char RightToLeftOverride = '\u202E';

    public static IEnumerable<Detection> Analyze(string path)
    {
        var name = Path.GetFileName(path);

        // Bestandsnaam met RLO-teken: "factuur\u202Efdp.exe" toont als "factuurexe.pdf"
        if (name.Contains(RightToLeftOverride))
        {
            yield return Make(path, "Suspicious.RLOFilename", ThreatCategory.Malware, Severity.High,
                "Bestandsnaam bevat een onzichtbaar omkeerteken om de echte extensie te verbergen.");
        }

        // Dubbele extensie: "foto.jpg.exe", "factuur.pdf .scr"
        var ext = Path.GetExtension(name);
        if (DisguiseOuter.Contains(ext) && !IsProgramLocation(path))
        {
            var inner = Path.GetFileNameWithoutExtension(name).TrimEnd(' ', '.');
            var innerExt = Path.GetExtension(inner);
            if (innerExt.Length > 0 && DisguiseInner.Contains(innerExt) && !Authenticode.IsSigned(path))
            {
                yield return Make(path, "Suspicious.DoubleExtension", ThreatCategory.Suspicious, Severity.High,
                    $"Uitvoerbaar bestand vermomd als {innerExt}-bestand.");
            }
        }

        // Scripts in de Opstarten-map
        var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        var commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        if ((PathUtil.IsUnder(path, startup) || PathUtil.IsUnder(path, commonStartup))
            && FileTypes.ScriptExtensions.Contains(ext))
        {
            yield return Make(path, "Suspicious.StartupScript", ThreatCategory.Suspicious, Severity.Medium,
                "Script dat automatisch start bij aanmelden.");
        }
    }

    // "factuur.pdf.exe": typische vermomming in mail/downloads. Bewust smal om valse meldingen
    // (bijv. "r.in.png.exe" van GIS-software, "chunk.zip.js" in extensies) te voorkomen.
    private static readonly HashSet<string> DisguiseOuter = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".jse", ".hta", ".wsf",
    };

    private static readonly HashSet<string> DisguiseInner = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".rtf", ".csv",
    };

    private static bool IsProgramLocation(string path) =>
        path.Contains(@"\Program Files", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\AppData\Local\Programs\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Extensions\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\node_modules\", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase);

    private static Detection Make(string path, string name, ThreatCategory cat, Severity sev, string details) => new()
    {
        Kind = DetectionKind.File,
        Category = cat,
        Severity = sev,
        Name = name,
        Engine = "Heuristiek",
        Location = path,
        FilePath = path,
        Details = details,
    };
}
