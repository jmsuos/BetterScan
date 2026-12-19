namespace BetterScan.Core;

public sealed class AppSettings
{
    // Engines
    public bool UseHashes { get; set; } = true;
    public bool UseYara { get; set; } = true;
    public bool UseClamAv { get; set; } = true;
    public bool UseHeuristics { get; set; } = true;
    public bool DetectPups { get; set; } = true;
    public bool YaraMemoryScan { get; set; } = false;

    // Scanopties
    public bool ScanAllFileTypes { get; set; } = false;
    public bool SkipDevFolders { get; set; } = true;
    public int MaxFileSizeMb { get; set; } = 100;

    // Uitsluitingen
    public List<string> ExcludedPaths { get; set; } = new();
    public List<string> ExcludedHashes { get; set; } = new();
    public List<string> ExcludedDetectionNames { get; set; } = new();

    // Updates
    public const string DefaultMirrorUrl = "https://github.com/jmsuos/betterscan/releases/download/mirror/manifest.json";

    /// <summary>Manifest van de database-mirror (GitHub Release). Leeg = rechtstreeks bij abuse.ch.</summary>
    public string? MirrorUrl { get; set; } = DefaultMirrorUrl;
    public string? MirrorFullId { get; set; }
    public string? MirrorDeltaSha { get; set; }
    public string? MirrorYaraSha { get; set; }

    /// <summary>Datum van het laatst geaccepteerde manifest; oudere manifesten worden geweigerd.</summary>
    public DateTime? MirrorGenerated { get; set; }

    /// <summary>Optioneel: extra vertrouwde publieke sleutel (PEM) voor een eigen mirror.</summary>
    public string? MirrorPublicKey { get; set; }

    public string? AbuseChAuthKey { get; set; }
    public int HashCount { get; set; }
    public DateTime? HashesUpdated { get; set; }
    public DateTime? HashFullDumpUpdated { get; set; }
    public string? YaraVersion { get; set; }
    public int YaraRuleFiles { get; set; }
    public DateTime? YaraRulesUpdated { get; set; }
    public string? ClamAvVersion { get; set; }
    public DateTime? ClamDbUpdated { get; set; }

    // Overig
    public bool ContextMenuEnabled { get; set; }
    public DateTime? LastScan { get; set; }
    public string? LastScanSummary { get; set; }
}

public static class SettingsStore
{
    private static readonly object Gate = new();

    public static AppSettings Load()
    {
        lock (Gate)
        {
            try
            {
                return Json.Load<AppSettings>(AppPaths.SettingsFile) ?? new AppSettings();
            }
            catch
            {
                return new AppSettings();
            }
        }
    }

    public static void Save(AppSettings settings)
    {
        lock (Gate)
        {
            Json.Save(AppPaths.SettingsFile, settings);
        }
    }
}
