using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;
using BetterScan.Core;

namespace BetterScan.App;

public sealed class DetectionItem : ObservableObject
{
    private string _status;

    public DetectionItem(Detection d)
    {
        Detection = d;
        _status = d.Status;
    }

    public Detection Detection { get; }

    public bool IsSelected
    {
        get => Detection.Selected;
        set
        {
            if (Detection.Selected == value) return;
            Detection.Selected = value;
            OnPropertyChanged();
        }
    }

    public string Status
    {
        get => _status;
        set
        {
            if (Set(ref _status, value)) Detection.Status = value;
        }
    }

    public ThreatCategory Category => Detection.Category;
    public string CategoryLabel => Detection.CategoryLabel;
    public string Name => Detection.Name;
    public string KindLabel => Detection.KindLabel;
    public string Location => Detection.Location;
    public string Engine => Detection.Engine;
    public string? Details => Detection.Details;
    public Severity Severity => Detection.Severity;
    public string SeverityLabel => Detection.Severity switch { Severity.High => "Hoog", Severity.Medium => "Middel", _ => "Laag" };
}

public sealed class ScanViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly DispatcherTimer _timer;
    private readonly Stopwatch _sw = new();
    private CancellationTokenSource? _cts;
    private ScanReport? _report;

    private bool _isScanning;
    private bool _hasResults;
    private bool _isRemediating;
    private string _title = "Scanner";
    private string _phase = "Nog geen scan gestart";
    private string? _current;
    private double _progress;
    private bool _isIndeterminate;
    private long _filesScanned;
    private int _detectionCount;
    private string _elapsed = "0:00";
    private string? _engineStatus;
    private string _summary = "";
    private string _remediationText = "";
    private bool _rebootRequired;

    public ScanViewModel(MainViewModel main)
    {
        _main = main;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => Elapsed = FormatElapsed(_sw.Elapsed);

        CancelCommand = new RelayCommand(() => _cts?.Cancel(), () => IsScanning);
        RemediateCommand = new AsyncCommand(RemediateAsync, () => !IsScanning && !IsRemediating && Results.Any(r => r.IsSelected && r.Status == "Gedetecteerd"));
        IgnoreCommand = new RelayCommand(IgnoreSelected, () => !IsScanning && Results.Any(r => r.IsSelected));
        SelectAllCommand = new RelayCommand(() => { foreach (var r in Results) r.IsSelected = true; });
        SelectNoneCommand = new RelayCommand(() => { foreach (var r in Results) r.IsSelected = false; });
        BackCommand = new RelayCommand(() => _main.PageIndex = 0, () => !IsScanning);
        QuickScanCommand = new RelayCommand(() => _main.StartScan(new ScanRequest { Type = ScanType.Quick }), () => !IsScanning);
    }

    public ObservableCollection<DetectionItem> Results { get; } = new();

    public RelayCommand CancelCommand { get; }
    public AsyncCommand RemediateCommand { get; }
    public RelayCommand IgnoreCommand { get; }
    public RelayCommand SelectAllCommand { get; }
    public RelayCommand SelectNoneCommand { get; }
    public RelayCommand BackCommand { get; }
    public RelayCommand QuickScanCommand { get; }

    public bool IsScanning { get => _isScanning; private set { Set(ref _isScanning, value); OnPropertyChanged(nameof(IsIdle)); } }
    public bool IsIdle => !IsScanning && !HasResults;
    public bool HasResults { get => _hasResults; private set { Set(ref _hasResults, value); OnPropertyChanged(nameof(IsIdle)); OnPropertyChanged(nameof(IsClean)); } }
    public bool IsClean => HasResults && Results.Count == 0;
    public bool IsRemediating { get => _isRemediating; private set => Set(ref _isRemediating, value); }
    public string Title { get => _title; private set => Set(ref _title, value); }
    public string Phase { get => _phase; private set => Set(ref _phase, value); }
    public string? Current { get => _current; private set => Set(ref _current, value); }
    public double Progress { get => _progress; private set => Set(ref _progress, value); }
    public bool IsIndeterminate { get => _isIndeterminate; private set => Set(ref _isIndeterminate, value); }
    public long FilesScanned { get => _filesScanned; private set => Set(ref _filesScanned, value); }
    public int DetectionCount { get => _detectionCount; private set => Set(ref _detectionCount, value); }
    public string Elapsed { get => _elapsed; private set => Set(ref _elapsed, value); }
    public string? EngineStatus { get => _engineStatus; private set => Set(ref _engineStatus, value); }
    public string Summary { get => _summary; private set => Set(ref _summary, value); }
    public string RemediationText { get => _remediationText; private set => Set(ref _remediationText, value); }
    public bool RebootRequired { get => _rebootRequired; private set => Set(ref _rebootRequired, value); }

    public async void Start(ScanRequest request)
    {
        if (IsScanning) return;
        Results.Clear();
        HasResults = false;
        RemediationText = "";
        RebootRequired = false;
        DetectionCount = 0;
        FilesScanned = 0;
        Progress = 0;
        EngineStatus = null;
        Current = null;
        Title = request.Type switch
        {
            ScanType.Quick => "Snelle scan",
            ScanType.Full => "Volledige scan",
            _ => "Aangepaste scan",
        };
        IsScanning = true;
        _cts = new CancellationTokenSource();
        _sw.Restart();
        _timer.Start();
        CommandManagerHelper.Refresh();

        var progress = new Progress<ScanProgress>(OnProgress);
        try
        {
            _report = await new ScanEngine(_main.Settings).RunAsync(request, progress, _cts.Token);
        }
        catch (Exception ex)
        {
            MessageBox.Show("De scan is mislukt: " + ex.Message, "BetterScan", MessageBoxButton.OK, MessageBoxImage.Error);
            _report = null;
        }
        finally
        {
            _sw.Stop();
            _timer.Stop();
            Elapsed = FormatElapsed(_sw.Elapsed);
            IsScanning = false;
        }

        if (_report != null)
        {
            foreach (var d in _report.Detections) Results.Add(new DetectionItem(d));
            DetectionCount = Results.Count;
            FilesScanned = _report.FilesScanned;
            Progress = 100;
            IsIndeterminate = false;
            Phase = _report.Cancelled ? "Scan afgebroken" : "Scan voltooid";
            Current = null;
            EngineStatus = null;
            Summary = $"{_report.FilesScanned:N0} bestanden gescand in {_report.DurationLabel} · engines: {string.Join(", ", _report.Engines)}"
                      + (_report.Errors.Count > 0 ? $" · {_report.Errors.Count} melding(en) in rapport" : "");
            SaveReport();
            _main.Settings.LastScan = _report.Started;
            _main.Settings.LastScanSummary = $"{_report.TypeLabel}: " + (Results.Count == 0 ? "geen dreigingen" : $"{Results.Count} detectie(s)");
            _main.SaveSettings();
        }
        HasResults = true;
        OnPropertyChanged(nameof(IsClean));
        CommandManagerHelper.Refresh();
    }

    private void OnProgress(ScanProgress p)
    {
        Phase = p.Phase;
        Current = p.Current;
        FilesScanned = p.FilesScanned;
        DetectionCount = p.Detections;
        EngineStatus = p.EngineStatus;
        IsIndeterminate = p.Total <= 0;
        Progress = p.Total > 0 ? Math.Min(100, p.Done * 100.0 / p.Total) : 0;
    }

    private async Task RemediateAsync()
    {
        var selected = Results.Where(r => r.IsSelected && r.Status == "Gedetecteerd").ToList();
        if (selected.Count == 0) return;
        var programs = selected.Count(s => s.Detection.Kind == DetectionKind.InstalledProgram);
        var msg = $"{selected.Count} item(s) in quarantaine plaatsen of verwijderen?\n\nBestanden en registeritems worden eerst geback-upt en zijn te herstellen via Quarantaine."
                  + (selected.Any(s => s.Detection.ProcessIds.Count > 0) ? "\n\nLet op: draaiende processen van deze bestanden worden gestopt." : "")
                  + (programs > 0 ? $"\n\nVoor {programs} programma('s) wordt het verwijderprogramma gestart." : "");
        if (MessageBox.Show(msg, "BetterScan", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;

        IsRemediating = true;
        RemediationText = "Bezig met opschonen…";
        try
        {
            var status = new Progress<string>(s => RemediationText = "Bezig: " + s);
            var results = await Task.Run(() => Remediator.RemediateAsync(selected.Select(s => s.Detection), status));
            foreach (var r in results)
            {
                var item = selected.First(s => s.Detection == r.Detection);
                item.Status = r.Message;
            }
            var ok = results.Count(r => r.Success);
            RebootRequired = results.Any(r => r.RebootRequired);
            RemediationText = $"{ok} van {results.Count} item(s) opgeschoond."
                              + (ok < results.Count ? " Bekijk de Status-kolom voor details." : "")
                              + (RebootRequired ? " Herstart de computer om het opschonen af te ronden." : "");
            SaveReport();
        }
        finally
        {
            IsRemediating = false;
            CommandManagerHelper.Refresh();
        }
    }

    private void IgnoreSelected()
    {
        var selected = Results.Where(r => r.IsSelected).ToList();
        if (selected.Count == 0) return;
        if (MessageBox.Show($"{selected.Count} item(s) voortaan negeren (toevoegen aan uitsluitingen)?",
                "BetterScan", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;

        foreach (var item in selected)
        {
            var d = item.Detection;
            if (d.Kind == DetectionKind.File && d.FilePath != null)
            {
                if (!_main.Settings.ExcludedPaths.Contains(d.FilePath, StringComparer.OrdinalIgnoreCase))
                    _main.Settings.ExcludedPaths.Add(d.FilePath);
            }
            else
            {
                var key = ExclusionMatcher.KeyFor(d);
                if (!_main.Settings.ExcludedDetectionNames.Contains(key, StringComparer.OrdinalIgnoreCase))
                    _main.Settings.ExcludedDetectionNames.Add(key);
            }
            item.Status = "Genegeerd";
            item.IsSelected = false;
        }
        _main.SaveSettings();
        SaveReport();
    }

    private void SaveReport()
    {
        if (_report == null) return;
        try
        {
            ReportStore.Save(_report);
        }
        catch
        {
        }
    }

    public void CancelForShutdown() => _cts?.Cancel();

    private static string FormatElapsed(TimeSpan t) => t.TotalHours >= 1 ? t.ToString(@"h\:mm\:ss") : t.ToString(@"m\:ss");
}
