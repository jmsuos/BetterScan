using System.Collections;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using BetterScan.Core;
using Microsoft.Win32;

namespace BetterScan.App;

public sealed class QuarantineViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private string _message = "";

    public QuarantineViewModel(MainViewModel main)
    {
        _main = main;
        RestoreCommand = new AsyncCommand(p => RestoreAsync(p, exclude: false), HasSelection);
        RestoreExcludeCommand = new AsyncCommand(p => RestoreAsync(p, exclude: true), HasSelection);
        DeleteCommand = new RelayCommand(Delete, HasSelection);
        DeleteAllCommand = new RelayCommand(DeleteAll, _ => Items.Count > 0);
    }

    public ObservableCollection<QuarantineItem> Items { get; } = new();
    public AsyncCommand RestoreCommand { get; }
    public AsyncCommand RestoreExcludeCommand { get; }
    public RelayCommand DeleteCommand { get; }
    public RelayCommand DeleteAllCommand { get; }
    public string Message { get => _message; private set => Set(ref _message, value); }
    public bool IsEmpty => Items.Count == 0;

    private static bool HasSelection(object? p) => p is IList { Count: > 0 };

    public void Refresh()
    {
        Items.Clear();
        foreach (var i in QuarantineStore.List()) Items.Add(i);
        OnPropertyChanged(nameof(IsEmpty));
    }

    private async Task RestoreAsync(object? p, bool exclude)
    {
        if (p is not IList list) return;
        var items = list.Cast<QuarantineItem>().ToList();
        var question = exclude
            ? $"{items.Count} item(s) herstellen en voortaan negeren?"
            : $"{items.Count} item(s) herstellen naar de oorspronkelijke locatie?";
        if (MessageBox.Show(question + "\n\nDoe dit alleen als je zeker weet dat het geen malware is.",
                "BetterScan", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;

        var ok = 0;
        var errors = new List<string>();
        foreach (var item in items)
        {
            try
            {
                var overwrite = false;
                if (item.Kind is DetectionKind.File or DetectionKind.Process && item.FilePath != null && File.Exists(item.FilePath))
                {
                    overwrite = MessageBox.Show($"{item.FilePath} bestaat al. Overschrijven?", "BetterScan",
                        MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;
                    if (!overwrite) continue;
                }
                await Remediator.RestoreAsync(item, overwrite);
                if (exclude)
                {
                    if (item.Sha256 != null && !_main.Settings.ExcludedHashes.Contains(item.Sha256))
                        _main.Settings.ExcludedHashes.Add(item.Sha256);
                    else if (item.Kind is not DetectionKind.File and not DetectionKind.Process)
                        _main.Settings.ExcludedDetectionNames.Add(item.ThreatName + "|" + item.Location);
                    else if (item.FilePath != null)
                        _main.Settings.ExcludedPaths.Add(item.FilePath);
                }
                ok++;
            }
            catch (Exception ex)
            {
                errors.Add($"{item.Location}: {ex.Message}");
            }
        }
        _main.SaveSettings();
        Refresh();
        Message = $"{ok} item(s) hersteld." + (errors.Count > 0 ? " Fouten: " + string.Join("; ", errors) : "");
    }

    private void Delete(object? p)
    {
        if (p is not IList list) return;
        var items = list.Cast<QuarantineItem>().ToList();
        if (MessageBox.Show($"{items.Count} item(s) definitief verwijderen? Dit kan niet ongedaan worden gemaakt.",
                "BetterScan", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        foreach (var i in items) QuarantineStore.Delete(i);
        Refresh();
        Message = $"{items.Count} item(s) definitief verwijderd.";
    }

    private void DeleteAll(object? _)
    {
        if (MessageBox.Show($"Alle {Items.Count} item(s) in quarantaine definitief verwijderen?",
                "BetterScan", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        foreach (var i in Items.ToList()) QuarantineStore.Delete(i);
        Refresh();
        Message = "Quarantaine geleegd.";
    }
}

public sealed class ReportsViewModel : ObservableObject
{
    private ScanReport? _selected;

    public ReportsViewModel()
    {
        DeleteCommand = new RelayCommand(Delete, () => Selected != null);
        ExportCommand = new RelayCommand(Export, () => Selected != null);
        OpenFolderCommand = new RelayCommand(() => Process.Start("explorer.exe", AppPaths.Reports));
    }

    public ObservableCollection<ScanReport> Reports { get; } = new();
    public RelayCommand DeleteCommand { get; }
    public RelayCommand ExportCommand { get; }
    public RelayCommand OpenFolderCommand { get; }

    public ScanReport? Selected
    {
        get => _selected;
        set => Set(ref _selected, value);
    }

    public void Refresh()
    {
        var id = Selected?.Id;
        Reports.Clear();
        foreach (var r in ReportStore.List()) Reports.Add(r);
        Selected = Reports.FirstOrDefault(r => r.Id == id) ?? Reports.FirstOrDefault();
    }

    private void Delete()
    {
        if (Selected == null) return;
        ReportStore.Delete(Selected);
        Refresh();
    }

    private void Export()
    {
        if (Selected == null) return;
        var dlg = new SaveFileDialog
        {
            FileName = $"BetterScan_{Selected.Started:yyyyMMdd_HHmm}.txt",
            Filter = "Tekstbestand|*.txt",
        };
        if (dlg.ShowDialog() == true) File.WriteAllText(dlg.FileName, ReportStore.ToText(Selected));
    }
}

public sealed class ExclusionEntry
{
    public string Type { get; init; } = "";
    public string Value { get; init; } = "";
}

public sealed class SettingsViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private string _newHash = "";
    private ExclusionEntry? _selectedExclusion;

    public SettingsViewModel(MainViewModel main)
    {
        _main = main;
        AddFolderCommand = new RelayCommand(AddFolder);
        AddFileCommand = new RelayCommand(AddFile);
        AddHashCommand = new RelayCommand(AddHash, () => NewHash.Trim().Length == 64);
        RemoveExclusionCommand = new RelayCommand(RemoveExclusion, () => SelectedExclusion != null);
        OpenDataFolderCommand = new RelayCommand(() => Process.Start("explorer.exe", AppPaths.Root));
        OpenAbuseChCommand = new RelayCommand(() => Process.Start(new ProcessStartInfo("https://auth.abuse.ch/") { UseShellExecute = true }));
        SaveCommand = new RelayCommand(() => _main.SaveSettings());
    }

    public AppSettings S => _main.Settings;
    public ObservableCollection<ExclusionEntry> Exclusions { get; } = new();

    public RelayCommand AddFolderCommand { get; }
    public RelayCommand AddFileCommand { get; }
    public RelayCommand AddHashCommand { get; }
    public RelayCommand RemoveExclusionCommand { get; }
    public RelayCommand OpenDataFolderCommand { get; }
    public RelayCommand OpenAbuseChCommand { get; }
    public RelayCommand SaveCommand { get; }

    public string DataFolder => AppPaths.Root;

    public string NewHash { get => _newHash; set => Set(ref _newHash, value); }
    public ExclusionEntry? SelectedExclusion { get => _selectedExclusion; set => Set(ref _selectedExclusion, value); }

    public bool ContextMenuEnabled
    {
        get => S.ContextMenuEnabled;
        set
        {
            try
            {
                if (value) ShellIntegration.Enable();
                else ShellIntegration.Disable();
                S.ContextMenuEnabled = value;
                _main.SaveSettings();
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "BetterScan");
            }
            OnPropertyChanged();
        }
    }

    public void Refresh()
    {
        Exclusions.Clear();
        foreach (var p in S.ExcludedPaths) Exclusions.Add(new ExclusionEntry { Type = "Pad", Value = p });
        foreach (var h in S.ExcludedHashes) Exclusions.Add(new ExclusionEntry { Type = "Hash", Value = h });
        foreach (var n in S.ExcludedDetectionNames) Exclusions.Add(new ExclusionEntry { Type = "Detectie", Value = n });
        OnPropertyChanged(nameof(S));
        OnPropertyChanged(nameof(ContextMenuEnabled));
    }

    private void AddFolder()
    {
        var dlg = new OpenFolderDialog { Multiselect = true, Title = "Map(pen) uitsluiten van scans" };
        if (dlg.ShowDialog() != true) return;
        foreach (var f in dlg.FolderNames)
            if (!S.ExcludedPaths.Contains(f, StringComparer.OrdinalIgnoreCase)) S.ExcludedPaths.Add(f);
        _main.SaveSettings();
        Refresh();
    }

    private void AddFile()
    {
        var dlg = new OpenFileDialog { Multiselect = true, Title = "Bestand(en) uitsluiten van scans" };
        if (dlg.ShowDialog() != true) return;
        foreach (var f in dlg.FileNames)
            if (!S.ExcludedPaths.Contains(f, StringComparer.OrdinalIgnoreCase)) S.ExcludedPaths.Add(f);
        _main.SaveSettings();
        Refresh();
    }

    private void AddHash()
    {
        var h = NewHash.Trim().ToLowerInvariant();
        if (!S.ExcludedHashes.Contains(h)) S.ExcludedHashes.Add(h);
        NewHash = "";
        _main.SaveSettings();
        Refresh();
    }

    private void RemoveExclusion()
    {
        if (SelectedExclusion == null) return;
        var e = SelectedExclusion;
        switch (e.Type)
        {
            case "Pad": S.ExcludedPaths.Remove(e.Value); break;
            case "Hash": S.ExcludedHashes.Remove(e.Value); break;
            default: S.ExcludedDetectionNames.Remove(e.Value); break;
        }
        _main.SaveSettings();
        Refresh();
    }
}
