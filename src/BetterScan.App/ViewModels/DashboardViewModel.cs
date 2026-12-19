using System.Collections.ObjectModel;
using System.Text;
using System.Windows;
using BetterScan.Core;
using Microsoft.Win32;

namespace BetterScan.App;

public sealed class EngineStatus
{
    public string Name { get; init; } = "";
    public string Detail { get; init; } = "";
    public bool Ok { get; init; }
}

public sealed class DashboardViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly StringBuilder _log = new();
    private string _updateLog = "";
    private bool _isUpdating;
    private string _lastScanText = "";
    private string _statusTitle = "";
    private string _statusText = "";
    private bool _statusOk;
    private int _quarantineCount;
    private CancellationTokenSource? _updateCts;

    public DashboardViewModel(MainViewModel main)
    {
        _main = main;
        QuickScanCommand = new RelayCommand(() => _main.StartScan(new ScanRequest { Type = ScanType.Quick }), () => !_main.Scan.IsScanning && !IsUpdating);
        FullScanCommand = new RelayCommand(() => _main.StartScan(new ScanRequest { Type = ScanType.Full }), () => !_main.Scan.IsScanning && !IsUpdating);
        CustomFolderCommand = new RelayCommand(PickFolders, () => !_main.Scan.IsScanning && !IsUpdating);
        CustomFileCommand = new RelayCommand(PickFiles, () => !_main.Scan.IsScanning && !IsUpdating);
        UpdateCommand = new AsyncCommand(UpdateAsync, () => !_main.Scan.IsScanning && !IsUpdating);
        CancelUpdateCommand = new RelayCommand(() => _updateCts?.Cancel(), () => IsUpdating);
    }

    public ObservableCollection<EngineStatus> Engines { get; } = new();

    public RelayCommand QuickScanCommand { get; }
    public RelayCommand FullScanCommand { get; }
    public RelayCommand CustomFolderCommand { get; }
    public RelayCommand CustomFileCommand { get; }
    public AsyncCommand UpdateCommand { get; }
    public RelayCommand CancelUpdateCommand { get; }

    public string UpdateLog { get => _updateLog; private set => Set(ref _updateLog, value); }
    public bool IsUpdating { get => _isUpdating; private set => Set(ref _isUpdating, value); }
    public string LastScanText { get => _lastScanText; private set => Set(ref _lastScanText, value); }
    public string StatusTitle { get => _statusTitle; private set => Set(ref _statusTitle, value); }
    public string StatusText { get => _statusText; private set => Set(ref _statusText, value); }
    public bool StatusOk { get => _statusOk; private set => Set(ref _statusOk, value); }
    public int QuarantineCount { get => _quarantineCount; private set => Set(ref _quarantineCount, value); }

    public void Refresh()
    {
        var s = _main.Settings;
        Engines.Clear();

        var hashCount = s.UseHashes ? HashDatabase.LoadShared().Count : 0;
        Engines.Add(new EngineStatus
        {
            Name = "Hash-database",
            Ok = !s.UseHashes || hashCount > 10,
            Detail = !s.UseHashes ? "Uitgeschakeld"
                : s.HashesUpdated == null ? "Nog niet gedownload"
                : $"{hashCount:N0} hashes · {Ago(s.HashesUpdated)}",
        });
        Engines.Add(new EngineStatus
        {
            Name = "YARA",
            Ok = !s.UseYara || YaraEngine.IsReady,
            Detail = !s.UseYara ? "Uitgeschakeld"
                : YaraEngine.IsReady ? $"{s.YaraVersion} · {s.YaraRuleFiles} regelbestanden · {Ago(s.YaraRulesUpdated)}"
                : "Niet geïnstalleerd: klik op Bijwerken",
        });
        Engines.Add(new EngineStatus
        {
            Name = "ClamAV",
            Ok = !s.UseClamAv || ClamAvEngine.IsReady,
            Detail = !s.UseClamAv ? "Uitgeschakeld"
                : ClamAvEngine.IsReady ? $"{s.ClamAvVersion} · database {Ago(s.ClamDbUpdated)}"
                : "Niet geïnstalleerd: klik op Bijwerken",
        });
        Engines.Add(new EngineStatus
        {
            Name = "Heuristiek & systeemcontroles",
            Ok = true,
            Detail = s.UseHeuristics ? "Opstart, taken, services, browsers, hosts, Defender, PUP's" : "Uitgeschakeld",
        });

        var stale = new[] { s.HashesUpdated, s.YaraRulesUpdated, s.ClamDbUpdated }
            .Any(d => d != null && (DateTime.Now - d.Value).TotalDays > 7);
        var missing = Engines.Any(e => !e.Ok);
        StatusOk = !missing && !stale;
        StatusTitle = missing ? "Niet alle engines zijn klaar" : stale ? "Databases zijn verouderd" : "Klaar om te scannen";
        StatusText = missing ? "Klik op ‘Databases bijwerken’ om de detectie-engines te downloaden."
            : stale ? "Het is meer dan een week geleden dat er is bijgewerkt."
            : "BetterScan draait alleen als je hem opent. Er draait niets op de achtergrond.";

        LastScanText = s.LastScan == null ? "Nog geen scan uitgevoerd" : $"{s.LastScanSummary} · {s.LastScan:dd-MM-yyyy HH:mm}";
        QuarantineCount = QuarantineStore.List().Count;
        CommandManagerHelper.Refresh();
    }

    private static string Ago(DateTime? d)
    {
        if (d == null) return "nooit bijgewerkt";
        var span = DateTime.Now - d.Value;
        if (span.TotalMinutes < 2) return "zojuist bijgewerkt";
        if (span.TotalHours < 1) return $"{(int)span.TotalMinutes} min geleden";
        if (span.TotalDays < 1) return $"{(int)span.TotalHours} uur geleden";
        return $"{(int)span.TotalDays} dag(en) geleden";
    }

    private void PickFolders()
    {
        var dlg = new OpenFolderDialog { Multiselect = true, Title = "Kies map(pen) om te scannen" };
        if (dlg.ShowDialog() == true && dlg.FolderNames.Length > 0)
            _main.StartScan(new ScanRequest { Type = ScanType.Custom, Paths = dlg.FolderNames.ToList() });
    }

    private void PickFiles()
    {
        var dlg = new OpenFileDialog { Multiselect = true, Title = "Kies bestand(en) om te scannen" };
        if (dlg.ShowDialog() == true && dlg.FileNames.Length > 0)
            _main.StartScan(new ScanRequest { Type = ScanType.Custom, Paths = dlg.FileNames.ToList() });
    }

    private async Task UpdateAsync()
    {
        IsUpdating = true;
        _log.Clear();
        UpdateLog = "";
        _updateCts = new CancellationTokenSource();
        var dispatcher = Application.Current.Dispatcher;
        void Log(string line) => dispatcher.BeginInvoke(() =>
        {
            // Downloadvoortgang overschrijft de vorige regel
            if (line.TrimStart().StartsWith("Downloaden…") && _log.Length > 0)
            {
                var text = _log.ToString().TrimEnd('\r', '\n');
                var lastNl = text.LastIndexOf('\n');
                var last = lastNl >= 0 ? text[(lastNl + 1)..] : text;
                if (last.TrimStart().StartsWith("Downloaden…"))
                {
                    _log.Clear();
                    _log.Append(lastNl >= 0 ? text[..(lastNl + 1)] : "");
                }
            }
            _log.AppendLine(line);
            UpdateLog = _log.ToString();
        });

        try
        {
            using var um = new UpdateManager(_main.Settings, Log);
            await Task.Run(() => um.UpdateAllAsync(_updateCts.Token));
        }
        catch (OperationCanceledException)
        {
            Log("Bijwerken geannuleerd.");
        }
        finally
        {
            IsUpdating = false;
            _main.SaveSettings();
            Refresh();
        }
    }
}

internal static class CommandManagerHelper
{
    public static void Refresh() => System.Windows.Input.CommandManager.InvalidateRequerySuggested();
}
