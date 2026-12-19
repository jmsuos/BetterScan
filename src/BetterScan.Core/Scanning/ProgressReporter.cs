using System.Diagnostics;

namespace BetterScan.Core;

/// <summary>Thread-safe, gedempte voortgangsrapportage (max ~8x per seconde naar de UI).</summary>
public sealed class ProgressReporter
{
    private readonly IProgress<ScanProgress>? _target;
    private readonly Func<int> _detections;
    private readonly Stopwatch _sw = Stopwatch.StartNew();
    private readonly object _gate = new();
    private readonly Dictionary<string, (long Done, long Total)> _engines = new();
    private long _lastReport = -1000;
    private string _phase = "";
    private string? _current;
    private long _done;
    private long _total;
    private long _filesScanned;

    public ProgressReporter(IProgress<ScanProgress>? target, Func<int> detections)
    {
        _target = target;
        _detections = detections;
    }

    public long FilesScanned => Interlocked.Read(ref _filesScanned);

    public void Phase(string phase, long total = 0)
    {
        lock (_gate)
        {
            _phase = phase;
            _done = 0;
            _total = total;
            _current = null;
            _engines.Clear();
        }
        Report(force: true);
    }

    public void Tick(string? current, bool countFile = false)
    {
        Interlocked.Increment(ref _done);
        if (countFile) Interlocked.Increment(ref _filesScanned);
        _current = current;
        Report();
    }

    public void SetTotal(long total)
    {
        Interlocked.Exchange(ref _total, total);
        Report();
    }

    public void Engine(string name, long done, long total)
    {
        lock (_gate)
        {
            _engines[name] = (done, total);
        }
        Report();
    }

    public void Report(bool force = false)
    {
        if (_target == null) return;
        var now = _sw.ElapsedMilliseconds;
        if (!force && now - Interlocked.Read(ref _lastReport) < 120) return;
        Interlocked.Exchange(ref _lastReport, now);

        ScanProgress p;
        lock (_gate)
        {
            long done = Interlocked.Read(ref _done), total = Interlocked.Read(ref _total);
            string? engineStatus = null;
            if (_engines.Count > 0)
            {
                done = _engines.Values.Sum(e => e.Done);
                total = _engines.Values.Sum(e => e.Total);
                engineStatus = string.Join("   ·   ", _engines.Select(e => $"{e.Key}: {e.Value.Done:N0} / {e.Value.Total:N0}"));
            }
            p = new ScanProgress
            {
                Phase = _phase,
                Current = _current,
                Done = done,
                Total = total,
                FilesScanned = FilesScanned,
                Detections = _detections(),
                EngineStatus = engineStatus,
            };
        }
        _target.Report(p);
    }
}
