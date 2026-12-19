using System.Text.Json.Serialization;

namespace BetterScan.Core;

public enum DetectionKind
{
    File,
    Process,
    RegistryValue,
    RegistryKey,
    ScheduledTask,
    Service,
    BrowserExtension,
    HostsEntry,
    DefenderExclusion,
    InstalledProgram,
}

/// <summary>Malware, PUP (ongewenst programma), PUM (ongewenste wijziging) of Verdacht.</summary>
public enum ThreatCategory
{
    Malware,
    PUP,
    PUM,
    Suspicious,
}

public enum Severity
{
    Low,
    Medium,
    High,
}

public enum ScanType
{
    Quick,
    Full,
    Custom,
}

public sealed class Detection
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DetectionKind Kind { get; set; }
    public ThreatCategory Category { get; set; }
    public Severity Severity { get; set; }

    /// <summary>Naam van de dreiging, bijv. "Win.Trojan.Agent" of "PUM.Hijack.Shell".</summary>
    public string Name { get; set; } = "";

    /// <summary>Engine(s) die het gevonden hebben: Hash, YARA, ClamAV, Heuristiek.</summary>
    public string Engine { get; set; } = "";

    /// <summary>Wat de gebruiker ziet: bestandspad, registersleutel, taaknaam enz.</summary>
    public string Location { get; set; } = "";

    public string? Details { get; set; }

    /// <summary>Bijbehorend bestand (voor bestanden, processen, autoruns).</summary>
    public string? FilePath { get; set; }

    public string? Sha256 { get; set; }

    // Registergegevens (RegistryValue / RegistryKey / Service / InstalledProgram)
    public string? RegHive { get; set; }
    public string? RegKey { get; set; }
    public string? RegValueName { get; set; }

    /// <summary>Als gezet: zet de registerwaarde terug naar deze standaard in plaats van verwijderen.</summary>
    public string? ResetValue { get; set; }

    /// <summary>Extra info voor herstel (hosts-regel, type Defender-uitsluiting, ...).</summary>
    public string? Extra { get; set; }

    public List<int> ProcessIds { get; set; } = new();

    public bool Selected { get; set; } = true;

    public string Status { get; set; } = "Gedetecteerd";

    [JsonIgnore]
    public string CategoryLabel => Category switch
    {
        ThreatCategory.Malware => "Malware",
        ThreatCategory.PUP => "PUP",
        ThreatCategory.PUM => "PUM",
        _ => "Verdacht",
    };

    [JsonIgnore]
    public string KindLabel => Kind switch
    {
        DetectionKind.File => "Bestand",
        DetectionKind.Process => "Proces",
        DetectionKind.RegistryValue => "Registerwaarde",
        DetectionKind.RegistryKey => "Registersleutel",
        DetectionKind.ScheduledTask => "Geplande taak",
        DetectionKind.Service => "Service",
        DetectionKind.BrowserExtension => "Browserextensie",
        DetectionKind.HostsEntry => "Hosts-bestand",
        DetectionKind.DefenderExclusion => "Defender-uitsluiting",
        DetectionKind.InstalledProgram => "Programma",
        _ => Kind.ToString(),
    };

    public static int CategoryRank(ThreatCategory c) => c switch
    {
        ThreatCategory.Malware => 3,
        ThreatCategory.PUP => 2,
        ThreatCategory.PUM => 1,
        _ => 0,
    };
}

public sealed class ScanRequest
{
    public ScanType Type { get; set; }
    public List<string> Paths { get; set; } = new();
}

public sealed class ScanReport
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public ScanType Type { get; set; }
    public DateTime Started { get; set; }
    public DateTime Finished { get; set; }
    public long FilesScanned { get; set; }
    public bool Cancelled { get; set; }
    public List<string> Targets { get; set; } = new();
    public List<string> Engines { get; set; } = new();
    public List<Detection> Detections { get; set; } = new();
    public List<string> Errors { get; set; } = new();

    [JsonIgnore]
    public TimeSpan Duration => Finished - Started;

    [JsonIgnore]
    public string TypeLabel => Type switch
    {
        ScanType.Quick => "Snelle scan",
        ScanType.Full => "Volledige scan",
        _ => "Aangepaste scan",
    };

    [JsonIgnore]
    public string DurationLabel => Duration.TotalHours >= 1
        ? Duration.ToString(@"h\:mm\:ss")
        : Duration.ToString(@"m\:ss");
}

public sealed class ScanProgress
{
    public string Phase { get; init; } = "";
    public string? Current { get; init; }
    public long Done { get; init; }
    public long Total { get; init; }
    public long FilesScanned { get; init; }
    public int Detections { get; init; }
    public string? EngineStatus { get; init; }
}
