using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

namespace BetterScan.Core;

/// <summary>Start externe tools (yara, clamscan, freshclam, schtasks, reg) zonder venster.</summary>
public static class ProcessRunner
{
    private static readonly ConcurrentDictionary<int, Process> Running = new();

    public static async Task<int> RunAsync(
        string exe,
        IEnumerable<string> args,
        Action<string>? onOutput = null,
        Action<string>? onError = null,
        CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        var dir = Path.GetDirectoryName(exe);
        if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir)) psi.WorkingDirectory = dir;
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var p = new Process { StartInfo = psi };
        p.OutputDataReceived += (_, e) => { if (e.Data != null) onOutput?.Invoke(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (e.Data != null) onError?.Invoke(e.Data); };
        p.Start();
        Running[p.Id] = p;
        try
        {
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            try
            {
                await p.WaitForExitAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { p.Kill(entireProcessTree: true); } catch { }
                throw;
            }
            p.WaitForExit(); // zorgt dat alle output is verwerkt
            return p.ExitCode;
        }
        finally
        {
            Running.TryRemove(p.Id, out _);
        }
    }

    /// <summary>Tekstoutput ophalen van een kort commando.</summary>
    public static async Task<(int Exit, string Output)> CaptureAsync(string exe, IEnumerable<string> args, CancellationToken ct = default)
    {
        var sb = new StringBuilder();
        var code = await RunAsync(exe, args, l => { lock (sb) sb.AppendLine(l); }, l => { lock (sb) sb.AppendLine(l); }, ct);
        return (code, sb.ToString());
    }

    /// <summary>Stopt alle nog lopende child-processen (bij afsluiten van de app).</summary>
    public static void KillAll()
    {
        foreach (var p in Running.Values)
        {
            try { p.Kill(entireProcessTree: true); } catch { }
        }
    }

    public static string SystemExe(string name) => Path.Combine(Environment.SystemDirectory, name);
}
