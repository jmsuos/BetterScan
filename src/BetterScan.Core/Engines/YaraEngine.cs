using System.Text;

namespace BetterScan.Core;

/// <summary>Scant bestanden en procesgeheugen met YARA (yara64.exe + gecompileerde regels).</summary>
public static class YaraEngine
{
    public static bool IsReady => File.Exists(AppPaths.YaraExe) && File.Exists(AppPaths.YaraCompiled);

    public static async Task ScanFilesAsync(
        IReadOnlyList<string> files,
        Action<Detection> onDetection,
        Action<long> onProgress,
        List<string> errors,
        CancellationToken ct)
    {
        const int chunkSize = 1500;
        var threads = Math.Max(1, Math.Min(Environment.ProcessorCount, 16)).ToString();
        var lookup = new HashSet<string>(files, StringComparer.OrdinalIgnoreCase);
        long done = 0;

        for (var i = 0; i < files.Count; i += chunkSize)
        {
            ct.ThrowIfCancellationRequested();
            var chunk = files.Skip(i).Take(chunkSize).ToList();
            var listFile = Path.Combine(AppPaths.Temp, $"yara_{Guid.NewGuid():N}.txt");
            // yara64 op Windows leest --scan-list als UTF-16 LE (zonder BOM)
            await File.WriteAllLinesAsync(listFile, chunk, new UnicodeEncoding(bigEndian: false, byteOrderMark: false), ct);
            var openErrors = 0;
            try
            {
                var args = new[] { "-C", "-w", "-f", "-a", "60", "-p", threads, "--scan-list", AppPaths.YaraCompiled, listFile };
                await ProcessRunner.RunAsync(AppPaths.YaraExe, args, line =>
                {
                    var sp = line.IndexOf(' ');
                    if (sp <= 0) return;
                    var rule = line[..sp];
                    var path = line[(sp + 1)..].Trim();
                    if (rule.StartsWith("error", StringComparison.OrdinalIgnoreCase) || rule.StartsWith("warning", StringComparison.OrdinalIgnoreCase)) return;
                    var (cat, sev) = Classify(rule);
                    onDetection(new Detection
                    {
                        Kind = DetectionKind.File,
                        Category = cat,
                        Severity = sev,
                        Name = "YARA." + rule,
                        Engine = "YARA",
                        Location = path,
                        FilePath = path,
                    });
                }, err =>
                {
                    if (err.Contains("could not open")) { Interlocked.Increment(ref openErrors); return; }
                    if (err.StartsWith("error", StringComparison.OrdinalIgnoreCase))
                        lock (errors) { if (errors.Count < 200) errors.Add("YARA: " + err); }
                }, ct);
                if (openErrors > chunk.Count / 2)
                    lock (errors) errors.Add($"YARA: {openErrors} van {chunk.Count} bestanden konden niet geopend worden.");
            }
            finally
            {
                TryDelete(listFile);
            }
            done += chunk.Count;
            onProgress(done);
        }
    }

    public static async Task ScanProcessesAsync(
        IReadOnlyList<(int Pid, string Name, string? Path)> processes,
        Action<Detection> onDetection,
        Action<long> onProgress,
        CancellationToken ct)
    {
        long done = 0;
        var self = Environment.ProcessId;
        await Parallel.ForEachAsync(processes, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct }, async (p, token) =>
        {
            if (p.Pid is 0 or 4 || p.Pid == self) { onProgress(Interlocked.Increment(ref done)); return; }
            var args = new[] { "-C", "-w", "-f", "-a", "20", AppPaths.YaraCompiled, p.Pid.ToString() };
            try
            {
                await ProcessRunner.RunAsync(AppPaths.YaraExe, args, line =>
                {
                    var sp = line.IndexOf(' ');
                    if (sp <= 0) return;
                    var rule = line[..sp];
                    var (cat, sev) = Classify(rule);
                    onDetection(new Detection
                    {
                        Kind = DetectionKind.Process,
                        // Geheugenhits zijn minder zeker dan bestandshits
                        Category = cat == ThreatCategory.Malware ? ThreatCategory.Suspicious : cat,
                        Severity = Severity.Medium,
                        Name = "YARA.Memory." + rule,
                        Engine = "YARA (geheugen)",
                        Location = $"{p.Name} (PID {p.Pid})",
                        FilePath = p.Path,
                        ProcessIds = new List<int> { p.Pid },
                    });
                }, null, token);
            }
            catch (OperationCanceledException) { throw; }
            catch { /* proces beveiligd of al gestopt */ }
            onProgress(Interlocked.Increment(ref done));
        });
    }

    /// <summary>Vertaalt signature-base regelnamen naar categorie en ernst.</summary>
    public static (ThreatCategory, Severity) Classify(string rule)
    {
        var r = rule.ToUpperInvariant();
        if (r.StartsWith("PUA_") || r.Contains("ADWARE") || r.StartsWith("PUP_"))
            return (ThreatCategory.PUP, Severity.Medium);
        // Hunting-/methodologieregels zijn bedoeld voor analisten en geven veel valse meldingen
        if (r.Contains("SUSP") || r.StartsWith("GEN_") || r.Contains("ANOMALY") || r.StartsWith("METHODOLOGY")
            || r.Contains("_HUNT") || r.StartsWith("HUNT"))
            return (ThreatCategory.Suspicious, Severity.Low);
        if (r.StartsWith("HKTL_") || r.StartsWith("HACKTOOL") || r.StartsWith("PS_") || r.StartsWith("LOG_") || r.StartsWith("EXPL_"))
            return (ThreatCategory.Suspicious, Severity.Medium);
        return (ThreatCategory.Malware, Severity.High);
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch { }
    }
}
