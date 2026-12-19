using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace BetterScan.Core;

/// <summary>
/// Scant bestanden met ClamAV. Bij voorkeur via een tijdelijke clamd (database één keer laden,
/// meerdere clamdscan-clients parallel, ~5x sneller). clamd draait alleen tijdens de scan en
/// wordt daarna altijd gestopt. Valt terug op clamscan.exe als clamd niet beschikbaar is.
/// </summary>
public static class ClamAvEngine
{
    private static string ClamdExe => Path.Combine(AppPaths.ClamToolDir, "clamd.exe");
    private static string ClamdScanExe => Path.Combine(AppPaths.ClamToolDir, "clamdscan.exe");

    public static bool IsReady =>
        File.Exists(AppPaths.ClamScanExe)
        && Directory.EnumerateFiles(AppPaths.ClamDbDir).Any(f =>
            f.EndsWith(".cvd", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".cld", StringComparison.OrdinalIgnoreCase));

    public static async Task ScanFilesAsync(
        IReadOnlyList<string> files,
        int maxFileSizeMb,
        Action<Detection> onDetection,
        Action<long> onProgress,
        List<string> errors,
        CancellationToken ct)
    {
        if (files.Count == 0) return;
        long done = 0;
        var completed = new System.Collections.Concurrent.ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        var daemonFailed = 0;
        void OnLine(string line)
        {
            var sep = line.LastIndexOf(": ", StringComparison.Ordinal);
            if (sep > 0) completed.TryAdd(line[..sep], 0);
            if (line.EndsWith(" FOUND", StringComparison.Ordinal))
            {
                var idx = line.LastIndexOf(": ", StringComparison.Ordinal);
                if (idx > 0)
                {
                    var path = line[..idx];
                    var sig = line[(idx + 2)..^6].Trim();
                    var (cat, sev) = Classify(sig);
                    onDetection(new Detection
                    {
                        Kind = DetectionKind.File,
                        Category = cat,
                        Severity = sev,
                        Name = sig,
                        Engine = "ClamAV",
                        Location = path,
                        FilePath = path,
                    });
                }
            }
            if (line.Contains(": ", StringComparison.Ordinal)) onProgress(Interlocked.Increment(ref done));
        }
        void OnError(string err)
        {
            if (err.Contains("Connection refused", StringComparison.OrdinalIgnoreCase)
                || err.Contains("Communication error", StringComparison.OrdinalIgnoreCase)
                || err.Contains("Could not connect", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Exchange(ref daemonFailed, 1);
                return;
            }
            if (err.Contains("ERROR", StringComparison.OrdinalIgnoreCase) && !err.Contains("Can't open", StringComparison.OrdinalIgnoreCase))
                lock (errors) { if (errors.Count < 200) errors.Add("ClamAV: " + err); }
        }

        IReadOnlyList<string> remaining = files;
        var useDaemon = File.Exists(ClamdExe) && File.Exists(ClamdScanExe) && files.Count > 50;
        for (var attempt = 0; useDaemon && attempt < 3 && remaining.Count > 0; attempt++)
        {
            daemonFailed = 0;
            try
            {
                await ScanWithDaemonAsync(remaining, maxFileSizeMb, OnLine, OnError, ct);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                lock (errors) errors.Add("ClamAV: clamd-fout (" + ex.Message + ")");
                daemonFailed = 1;
            }
            remaining = remaining.Where(f => !completed.ContainsKey(f)).ToList();
            if (daemonFailed == 0) remaining = Array.Empty<string>();
            else if (remaining.Count > 0)
                lock (errors) errors.Add($"ClamAV: clamd stopte onverwacht, {remaining.Count} bestand(en) opnieuw (poging {attempt + 2}).");
        }
        if (remaining.Count == 0)
        {
            onProgress(files.Count);
            return;
        }

        // Terugval: los clamscan-proces (een crash raakt alleen dat proces)
        var listFile = Path.Combine(AppPaths.Temp, $"clam_{Guid.NewGuid():N}.txt");
        await File.WriteAllLinesAsync(listFile, remaining, new UTF8Encoding(false), ct);
        try
        {
            await ProcessRunner.RunAsync(AppPaths.ClamScanExe, new[]
            {
                "--database=" + AppPaths.ClamDbDir,
                "--file-list=" + listFile,
                "--no-summary",
                $"--max-filesize={maxFileSizeMb}M",
                $"--max-scansize={Math.Max(maxFileSizeMb * 2, 200)}M",
            }, OnLine, OnError, ct);
        }
        finally
        {
            TryDelete(listFile);
        }
        onProgress(files.Count);
    }

    private static async Task ScanWithDaemonAsync(
        IReadOnlyList<string> files, int maxFileSizeMb, Action<string> onLine, Action<string> onError, CancellationToken ct)
    {
        var clients = Math.Clamp(Environment.ProcessorCount / 2, 2, 12);
        var port = FreePort();
        var id = Guid.NewGuid().ToString("N");
        var conf = Path.Combine(AppPaths.Temp, $"clamd_{id}.conf");
        await File.WriteAllTextAsync(conf,
            $"DatabaseDirectory {AppPaths.ClamDbDir}\r\n" +
            $"TCPSocket {port}\r\nTCPAddr 127.0.0.1\r\n" +
            $"MaxThreads {clients}\r\nMaxQueue {clients * 20}\r\n" +
            $"MaxFileSize {maxFileSizeMb}M\r\nMaxScanSize {Math.Max(maxFileSizeMb * 2, 200)}M\r\n" +
            "Foreground yes\r\nReadTimeout 300\r\nCommandReadTimeout 30\r\n", ct);

        var chunks = Enumerable.Range(0, clients)
            .Select(i => files.Where((_, idx) => idx % clients == i).ToList())
            .Where(c => c.Count > 0)
            .ToList();
        var lists = new List<string>();

        using var daemonCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var daemon = ProcessRunner.RunAsync(ClamdExe, new[] { "--config-file=" + conf }, null, null, daemonCts.Token);
        try
        {
            // Wachten tot clamd de database geladen heeft
            var sw = Stopwatch.StartNew();
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                if (daemon.IsCompleted) throw new InvalidOperationException("clamd stopte onverwacht");
                var (_, output) = await ProcessRunner.CaptureAsync(ClamdScanExe, new[] { "--config-file=" + conf, "--ping", "1" }, ct);
                if (output.Contains("PONG")) break;
                if (sw.Elapsed > TimeSpan.FromMinutes(3)) throw new TimeoutException("clamd start niet");
                await Task.Delay(500, ct);
            }

            var tasks = new List<Task>();
            foreach (var chunk in chunks)
            {
                var list = Path.Combine(AppPaths.Temp, $"clamd_{id}_{lists.Count}.txt");
                lists.Add(list);
                await File.WriteAllLinesAsync(list, chunk, new UTF8Encoding(false), ct);
                tasks.Add(ProcessRunner.RunAsync(ClamdScanExe,
                    new[] { "--config-file=" + conf, "--file-list=" + list, "--no-summary" }, onLine, onError, ct));
            }
            await Task.WhenAll(tasks);
        }
        finally
        {
            daemonCts.Cancel(); // stopt clamd (kill)
            try { await daemon; } catch { }
            TryDelete(conf);
            foreach (var l in lists) TryDelete(l);
        }
    }

    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private static void TryDelete(string p)
    {
        try { File.Delete(p); } catch { }
    }

    public static (ThreatCategory, Severity) Classify(string sig)
    {
        if (sig.StartsWith("PUA.", StringComparison.OrdinalIgnoreCase)) return (ThreatCategory.PUP, Severity.Medium);
        if (sig.StartsWith("Heuristics.", StringComparison.OrdinalIgnoreCase)) return (ThreatCategory.Suspicious, Severity.Medium);
        return (ThreatCategory.Malware, Severity.High);
    }
}
