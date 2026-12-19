using System.Windows;
using BetterScan.Core;

namespace BetterScan.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += (_, args) =>
        {
            MessageBox.Show("Onverwachte fout: " + args.Exception.Message, "BetterScan", MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };

        var vm = new MainViewModel();
        var window = new MainWindow { DataContext = vm };
        MainWindow = window;
        window.Show();

        // Ontwikkelaarstest: "--render-test <map>" slaat elke pagina op als PNG en sluit af
        var rt = Array.FindIndex(e.Args, a => a == "--render-test");
        if (rt >= 0 && rt + 1 < e.Args.Length)
        {
            RenderTest(window, vm, e.Args[rt + 1]);
            return;
        }

        // "BetterScan.exe --scan <pad> [<pad>...]" (bijv. vanuit het rechtermuismenu)
        var idx = Array.FindIndex(e.Args, a => a.Equals("--scan", StringComparison.OrdinalIgnoreCase));
        if (idx >= 0 && idx + 1 < e.Args.Length)
        {
            var paths = e.Args.Skip(idx + 1).Where(a => !a.StartsWith("--")).ToList();
            vm.StartScan(new ScanRequest { Type = ScanType.Custom, Paths = paths });
        }
        else if (e.Args.Any(a => a.Equals("--quick", StringComparison.OrdinalIgnoreCase)))
        {
            vm.StartScan(new ScanRequest { Type = ScanType.Quick });
        }
    }

    private async void RenderTest(Window window, MainViewModel vm, string dir)
    {
        System.IO.Directory.CreateDirectory(dir);
        for (var i = 0; i < 5; i++)
        {
            vm.PageIndex = i;
            await Task.Delay(600);
            window.UpdateLayout();
            var bmp = new System.Windows.Media.Imaging.RenderTargetBitmap(
                (int)window.ActualWidth, (int)window.ActualHeight, 96, 96, System.Windows.Media.PixelFormats.Pbgra32);
            bmp.Render(window);
            var enc = new System.Windows.Media.Imaging.PngBitmapEncoder();
            enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bmp));
            using var fs = System.IO.File.Create(System.IO.Path.Combine(dir, $"page{i}.png"));
            enc.Save(fs);
        }
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        // Zorg dat er na afsluiten echt niets meer draait
        ProcessRunner.KillAll();
        base.OnExit(e);
    }
}
