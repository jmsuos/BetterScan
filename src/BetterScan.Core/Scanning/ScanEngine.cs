using System.Collections.Concurrent;

namespace BetterScan.Core;

/// <summary>
/// Voert een scan uit in fases:
/// 1. processen  2. systeemcontroles  3. bestanden zoeken
/// 4. hash + heuristiek per bestand  5. YARA en ClamAV (parallel, in batches)
/// </summary>
public sealed class ScanEngine
{
    private const long QuickClamMaxBytes = 20L * 1024 * 1024;

    private readonly AppSettings _s;

    public ScanEngine(AppSettings settings) => _s = settings;

    public async Task<ScanReport> RunAsync(ScanRequest req, IProgress<ScanProgress>? progress, CancellationToken ct)
    {
        var report = new ScanReport { Type = req.Type, Started = DateTime.Now, Targets = req.Paths.ToList() };
        var detections = new ConcurrentBag<Detection>();
        var errors = new List<string>();
        var reporter = new ProgressReporter(progress, () => detections.Count);
        var exclusions = new ExclusionMatcher(_s);
        var processes = new List<(int Pid, string Name, string? Path)>();

        try
        {
            await Task.Run(async () =>
            {
                var priority = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                // 1 + 2: processen en systeem
                if (req.Type != ScanType.Custom)
                {
                    reporter.Phase("Actieve processen controleren");
                    processes = ProcessScanner.GetProcesses();
                    foreach (var p in processes)
                        if (p.Path != null) priority.Add(p.Path);

                    if (_s.UseHeuristics)
                    {
                        report.Engines.Add("Heuristiek");
                        var ctx = new SystemScanContext(_s);
                        foreach (var scanner in SystemScanners.All(_s))
                        {
                            ct.ThrowIfCancellationRequested();
                            reporter.Phase("Systeem: " + scanner.Name);
                            try
                            {
                                scanner.Scan(ctx, ct);
                            }
                            catch (OperationCanceledException)
                            {
                                throw;
                            }
                            catch (Exception ex)
                            {
                                errors.Add($"{scanner.Name}: {ex.Message}");
                            }
                        }
                        foreach (var d in ctx.Detections) detections.Add(d);
                        errors.AddRange(ctx.Errors);
                        priority.UnionWith(ctx.ReferencedFiles);
                    }
                }
                else if (_s.UseHeuristics)
                {
                    report.Engines.Add("Heuristiek");
                }

                // 3: bestanden zoeken
                reporter.Phase("Bestanden zoeken");
                var files = FileCollector.Collect(req, _s, priority, exclusions, reporter, ct);

                // 4: hash + heuristiek
                HashDatabase? hashDb = null;
                if (_s.UseHashes)
                {
                    hashDb = HashDatabase.LoadShared();
                    report.Engines.Add($"Hash ({hashDb.Count:N0})");
                }
                reporter.Phase("Bestanden analyseren", files.Count);
                var batchFiles = new ConcurrentBag<string>();
                await Parallel.ForEachAsync(files,
                    new ParallelOptions { MaxDegreeOfParallelism = Environment.ProcessorCount, CancellationToken = ct },
                    (path, _) =>
                    {
                        try
                        {
                            string? sha = null;
                            if (hashDb != null || exclusions.HasHashExclusions) sha = FileTypes.Sha256(path);
                            if (exclusions.IsHashExcluded(sha))
                            {
                                reporter.Tick(path, countFile: true);
                                return ValueTask.CompletedTask;
                            }
                            batchFiles.Add(path);
                            if (sha != null && hashDb?.Lookup(sha) is { } name)
                            {
                                detections.Add(new Detection
                                {
                                    Kind = DetectionKind.File,
                                    Category = ThreatCategory.Malware,
                                    Severity = Severity.High,
                                    Name = name,
                                    Engine = "Hash",
                                    Location = path,
                                    FilePath = path,
                                    Sha256 = sha,
                                });
                            }
                            if (_s.UseHeuristics)
                            {
                                foreach (var d in FileHeuristics.Analyze(path)) detections.Add(d);
                            }
                        }
                        catch (IOException)
                        {
                        }
                        catch (UnauthorizedAccessException)
                        {
                        }
                        reporter.Tick(path, countFile: true);
                        return ValueTask.CompletedTask;
                    });

                // 5: YARA en ClamAV
                var batch = batchFiles.ToList();
                var tasks = new List<Task>();
                var useYara = _s.UseYara && YaraEngine.IsReady;
                var useClam = _s.UseClamAv && ClamAvEngine.IsReady;
                var yaraMem = useYara && _s.YaraMemoryScan && req.Type != ScanType.Custom;
                if (useYara || useClam || yaraMem) reporter.Phase("Diepe scan");

                if (useYara)
                {
                    report.Engines.Add("YARA");
                    reporter.Engine("YARA", 0, batch.Count);
                    tasks.Add(Timed(report, "YARA", YaraEngine.ScanFilesAsync(batch, detections.Add, n => reporter.Engine("YARA", n, batch.Count), errors, ct)));
                }
                if (useClam)
                {
                    report.Engines.Add("ClamAV");
                    // Snelle scan: grote archieven/installers overslaan in ClamAV (hash + YARA zien ze wel)
                    var clamBatch = req.Type == ScanType.Quick
                        ? batch.Where(f => { try { return new FileInfo(f).Length <= QuickClamMaxBytes; } catch { return false; } }).ToList()
                        : batch;
                    reporter.Engine("ClamAV", 0, clamBatch.Count);
                    tasks.Add(Timed(report, "ClamAV", ClamAvEngine.ScanFilesAsync(clamBatch, _s.MaxFileSizeMb, detections.Add, n => reporter.Engine("ClamAV", n, clamBatch.Count), errors, ct)));
                }
                if (yaraMem)
                {
                    report.Engines.Add("YARA-geheugen");
                    var procs = processes;
                    reporter.Engine("Geheugen", 0, procs.Count);
                    tasks.Add(Timed(report, "YARA-geheugen", YaraEngine.ScanProcessesAsync(procs, detections.Add, n => reporter.Engine("Geheugen", n, procs.Count), ct)));
                }
                await Task.WhenAll(tasks);
            }, ct);
        }
        catch (OperationCanceledException)
        {
            report.Cancelled = true;
        }
        catch (Exception ex)
        {
            errors.Add("Scan afgebroken: " + ex.Message);
        }

        report.FilesScanned = reporter.FilesScanned;
        report.Detections = Finalize(detections, processes, exclusions);
        lock (errors) report.Errors = errors.Take(200).ToList();
        report.Finished = DateTime.Now;
        return report;
    }

    private static async Task Timed(ScanReport report, string name, Task work)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        await work;
        lock (report.Engines)
        {
            var i = report.Engines.IndexOf(name);
            if (i >= 0) report.Engines[i] = $"{name} ({sw.Elapsed:m\\:ss})";
        }
    }

    /// <summary>Voegt detecties van hetzelfde bestand samen, past uitsluitingen toe en koppelt processen.</summary>
    private static List<Detection> Finalize(
        IEnumerable<Detection> all,
        List<(int Pid, string Name, string? Path)> processes,
        ExclusionMatcher exclusions)
    {
        var result = new List<Detection>();

        foreach (var group in all.Where(d => d.Kind == DetectionKind.File).GroupBy(d => d.Location, StringComparer.OrdinalIgnoreCase))
        {
            var ordered = group
                .OrderByDescending(d => Detection.CategoryRank(d.Category))
                .ThenByDescending(d => d.Severity)
                .ToList();
            var primary = ordered[0];
            primary.Engine = string.Join(", ", ordered.Select(d => d.Engine).Distinct());
            var others = ordered.Skip(1).Select(d => d.Name).Where(n => n != primary.Name).Distinct().ToList();
            var details = ordered.Select(d => d.Details).Where(x => !string.IsNullOrEmpty(x)).Distinct().ToList();
            if (others.Count > 0) details.Add("Ook gedetecteerd als: " + string.Join(", ", others));
            primary.Details = details.Count > 0 ? string.Join("  ", details) : null;
            primary.Sha256 ??= ordered.Select(d => d.Sha256).FirstOrDefault(s => s != null);
            result.Add(primary);
        }
        result.AddRange(all.Where(d => d.Kind != DetectionKind.File));

        var pidsByPath = processes.Where(p => p.Path != null)
            .GroupBy(p => p.Path!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Select(p => p.Pid).ToList(), StringComparer.OrdinalIgnoreCase);

        foreach (var d in result)
        {
            if (d.Kind == DetectionKind.File && d.FilePath != null && pidsByPath.TryGetValue(d.FilePath, out var pids))
            {
                d.ProcessIds = pids;
                d.Details = ((d.Details ?? "") + "  Draait nu als proces " + string.Join(", ", pids) + ".").Trim();
            }
            if (d.Kind == DetectionKind.File && d.Sha256 == null && d.FilePath != null)
            {
                try { d.Sha256 = FileTypes.Sha256(d.FilePath); } catch { }
            }
            d.Selected = d.Category switch
            {
                ThreatCategory.Suspicious => d.Severity == Severity.High,
                _ => d.Severity != Severity.Low,
            };
        }

        return result
            .Where(d => !exclusions.IsExcluded(d))
            .OrderByDescending(d => Detection.CategoryRank(d.Category))
            .ThenByDescending(d => d.Severity)
            .ThenBy(d => d.Location)
            .ToList();
    }
}
