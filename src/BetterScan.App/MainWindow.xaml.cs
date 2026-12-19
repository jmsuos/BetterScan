using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace BetterScan.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
    }

    // Donkere titelbalk in de huisstijlkleur (Windows 11; op oudere versies wordt dit stil genegeerd).
    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            int dark = 1;
            DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int));      // DWMWA_USE_IMMERSIVE_DARK_MODE
            int caption = 0x0009080D;                                    // #0D0809 als COLORREF (BGR)
            DwmSetWindowAttribute(hwnd, 35, ref caption, sizeof(int));   // DWMWA_CAPTION_COLOR
            int border = 0x00281F6A;                                     // #6A1F28
            DwmSetWindowAttribute(hwnd, 34, ref border, sizeof(int));    // DWMWA_BORDER_COLOR
        }
        catch
        {
            // niet kritisch
        }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    protected override void OnClosing(CancelEventArgs e)
    {
        if (DataContext is MainViewModel vm)
        {
            if (vm.Scan.IsScanning)
            {
                var r = MessageBox.Show("Er loopt nog een scan. Afbreken en afsluiten?", "BetterScan",
                    MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (r != MessageBoxResult.Yes)
                {
                    e.Cancel = true;
                    return;
                }
                vm.Scan.CancelForShutdown();
            }
            vm.SaveSettings();
        }
        base.OnClosing(e);
    }
}
