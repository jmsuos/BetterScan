using Microsoft.Win32;

namespace BetterScan.App;

/// <summary>
/// Optioneel "Scannen met BetterScan" in het rechtermuismenu van Verkenner.
/// Dit is alleen een menu-item: er draait niets op de achtergrond.
/// </summary>
public static class ShellIntegration
{
    private static readonly string[] Keys =
    {
        @"Software\Classes\*\shell\BetterScan",
        @"Software\Classes\Directory\shell\BetterScan",
        @"Software\Classes\Drive\shell\BetterScan",
    };

    public static void Enable()
    {
        var exe = Environment.ProcessPath ?? throw new InvalidOperationException("Pad van de app onbekend.");
        foreach (var k in Keys)
        {
            using var key = Registry.CurrentUser.CreateSubKey(k);
            key.SetValue("", "Scannen met BetterScan");
            key.SetValue("Icon", exe);
            using var cmd = key.CreateSubKey("command");
            cmd.SetValue("", $"\"{exe}\" --scan \"%1\"");
        }
    }

    public static void Disable()
    {
        foreach (var k in Keys)
            Registry.CurrentUser.DeleteSubKeyTree(k, throwOnMissingSubKey: false);
    }
}
