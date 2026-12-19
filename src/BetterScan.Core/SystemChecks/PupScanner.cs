namespace BetterScan.Core;

/// <summary>Bekende ongewenste programma's (adware, nep-optimizers, toolbars).</summary>
public sealed class PupScanner : ISystemScanner
{
    public string Name => "Ongewenste programma's (PUP)";

    /// <summary>Breed als PUP geclassificeerde software. Uit te breiden via db\pup_names.txt.</summary>
    private static readonly string[] DefaultNames =
    {
        "Wajam", "Segurazo", "SAntivirus", "ByteFence", "OneLaunch", "Web Companion", "WebCompanion",
        "Conduit", "Babylon Toolbar", "MyWebSearch", "Crossrider", "OpenCandy", "InstallCore", "Search Protect",
    };

    private static readonly string[] SoftwareKeys =
    {
        "Wajam", "Segurazo", "ByteFence", "OneLaunch", "Conduit", "Babylon", "MyWebSearch", "Crossrider", "OpenCandy", "InstallCore",
    };

    private static readonly (string Hive, string Key)[] UninstallRoots =
    {
        ("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ("HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        ("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    };

    public void Scan(SystemScanContext ctx, CancellationToken ct)
    {
        var names = LoadNames();

        foreach (var (hive, rootKey) in UninstallRoots)
        {
            using var root = RegistryUtil.Open(hive, rootKey);
            if (root == null) continue;
            foreach (var sub in root.GetSubKeyNames())
            {
                using var k = root.OpenSubKey(sub);
                if (k?.GetValue("DisplayName") is not string display) continue;
                var match = names.FirstOrDefault(n => display.Contains(n, StringComparison.OrdinalIgnoreCase));
                if (match == null) continue;
                var uninstall = k.GetValue("QuietUninstallString") as string ?? k.GetValue("UninstallString") as string;
                var installDir = k.GetValue("InstallLocation") as string;
                if (!string.IsNullOrEmpty(installDir) && Directory.Exists(installDir))
                    foreach (var f in Directory.EnumerateFiles(installDir, "*.exe", SearchOption.TopDirectoryOnly)) ctx.AddFile(f);

                ctx.Add(new Detection
                {
                    Kind = DetectionKind.InstalledProgram,
                    Category = ThreatCategory.PUP,
                    Severity = Severity.Medium,
                    Name = "PUP.Optional." + Sanitize(match),
                    Engine = "Heuristiek",
                    Location = display,
                    Details = "Geïnstalleerd programma dat als ongewenst bekendstaat. Verwijderen start het verwijderprogramma.",
                    RegHive = hive,
                    RegKey = rootKey + "\\" + sub,
                    Extra = uninstall,
                });
            }
        }

        foreach (var hive in new[] { "HKLM", "HKCU" })
        {
            foreach (var name in SoftwareKeys)
            {
                foreach (var baseKey in new[] { "SOFTWARE", @"SOFTWARE\WOW6432Node" })
                {
                    if (hive == "HKCU" && baseKey.Contains("WOW")) continue;
                    var path = baseKey + "\\" + name;
                    using var k = RegistryUtil.Open(hive, path);
                    if (k == null) continue;
                    ctx.Add(new Detection
                    {
                        Kind = DetectionKind.RegistryKey,
                        Category = ThreatCategory.PUP,
                        Severity = Severity.Low,
                        Name = "PUP.Optional." + name + ".Leftover",
                        Engine = "Heuristiek",
                        Location = RegistryUtil.Display(hive, path),
                        Details = "Registersleutel van een ongewenst programma.",
                        RegHive = hive,
                        RegKey = path,
                    });
                }
            }
        }
    }

    private static List<string> LoadNames()
    {
        var list = new List<string>(DefaultNames);
        var f = AppPaths.PupNamesFile;
        if (!File.Exists(f))
        {
            File.WriteAllText(f, "# Extra programmanamen (deel van DisplayName) die als PUP gemeld worden, één per regel.\r\n");
        }
        else
        {
            list.AddRange(File.ReadLines(f).Select(l => l.Trim()).Where(l => l.Length > 2 && !l.StartsWith('#')));
        }
        return list;
    }

    private static string Sanitize(string s) => new(s.Where(char.IsLetterOrDigit).ToArray());
}
