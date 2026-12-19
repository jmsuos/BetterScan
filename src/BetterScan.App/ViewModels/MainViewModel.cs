using System.Security.Principal;
using BetterScan.Core;

namespace BetterScan.App;

public sealed class MainViewModel : ObservableObject
{
    private int _pageIndex;
    private object _currentPage;

    public MainViewModel()
    {
        Settings = SettingsStore.Load();
        Dashboard = new DashboardViewModel(this);
        Scan = new ScanViewModel(this);
        Quarantine = new QuarantineViewModel(this);
        Reports = new ReportsViewModel();
        SettingsPage = new SettingsViewModel(this);
        _currentPage = Dashboard;
        Dashboard.Refresh();
    }

    public AppSettings Settings { get; }
    public DashboardViewModel Dashboard { get; }
    public ScanViewModel Scan { get; }
    public QuarantineViewModel Quarantine { get; }
    public ReportsViewModel Reports { get; }
    public SettingsViewModel SettingsPage { get; }

    public bool IsAdmin { get; } = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    public string Version => "v" + (typeof(MainViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.0.0");

    public object CurrentPage
    {
        get => _currentPage;
        private set => Set(ref _currentPage, value);
    }

    /// <summary>0 Dashboard, 1 Scanner, 2 Quarantaine, 3 Rapporten, 4 Instellingen</summary>
    public int PageIndex
    {
        get => _pageIndex;
        set
        {
            if (!Set(ref _pageIndex, value)) return;
            SaveSettings();
            CurrentPage = value switch
            {
                1 => Scan,
                2 => Quarantine,
                3 => Reports,
                4 => SettingsPage,
                _ => Dashboard,
            };
            switch (value)
            {
                case 0: Dashboard.Refresh(); break;
                case 2: Quarantine.Refresh(); break;
                case 3: Reports.Refresh(); break;
                case 4: SettingsPage.Refresh(); break;
            }
        }
    }

    public void StartScan(ScanRequest request)
    {
        if (Scan.IsScanning) return;
        PageIndex = 1;
        Scan.Start(request);
    }

    public void SaveSettings()
    {
        try
        {
            SettingsStore.Save(Settings);
        }
        catch
        {
            // niet fataal
        }
    }
}
