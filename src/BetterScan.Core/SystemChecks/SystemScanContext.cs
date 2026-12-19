namespace BetterScan.Core;

public interface ISystemScanner
{
    string Name { get; }
    void Scan(SystemScanContext ctx, CancellationToken ct);
}

public sealed class SystemScanContext
{
    public SystemScanContext(AppSettings settings) => Settings = settings;

    public AppSettings Settings { get; }
    public List<Detection> Detections { get; } = new();
    public HashSet<string> ReferencedFiles { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> Errors { get; } = new();

    public void AddFile(string? path)
    {
        if (!string.IsNullOrEmpty(path) && Path.IsPathRooted(path)) ReferencedFiles.Add(path);
    }

    public void Add(Detection d) => Detections.Add(d);

    /// <summary>
    /// Standaard beoordeling van een opstartcommando: verdachte scriptpatronen of
    /// een niet-ondertekend programma op een plek waar gebruikers kunnen schrijven.
    /// </summary>
    public (string Name, Severity Severity, string Reason)? Evaluate(string command, string? exe)
    {
        var pattern = CommandAnalyzer.Analyze(command);
        if (pattern != null)
            return (pattern.Value.Name, pattern.Value.Severity, "Verdacht opstartcommando: " + command);

        if (exe != null && File.Exists(exe) && PathUtil.IsUserWritable(exe) && !Authenticode.IsSigned(exe))
        {
            var ext = Path.GetExtension(exe);
            if (FileTypes.ScriptExtensions.Contains(ext))
                return ("Suspicious.ScriptAutorun", Severity.Medium, "Script start automatisch vanaf een gebruikersmap.");
            return ("Suspicious.UnsignedAutorun", Severity.Low, "Niet-ondertekend programma start automatisch vanaf een gebruikersmap.");
        }
        return null;
    }
}

public static class SystemScanners
{
    public static IEnumerable<ISystemScanner> All(AppSettings s)
    {
        yield return new AutorunScanner();
        yield return new ScheduledTaskScanner();
        yield return new ServiceScanner();
        yield return new BrowserScanner();
        yield return new HostsScanner();
        yield return new DefenderExclusionScanner();
        if (s.DetectPups) yield return new PupScanner();
    }
}
