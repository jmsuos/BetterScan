using Microsoft.Win32;

namespace BetterScan.Core;

/// <summary>Run-sleutels, Opstarten-mappen, Winlogon, IFEO, AppInit en beleid dat tools blokkeert.</summary>
public sealed class AutorunScanner : ISystemScanner
{
    public string Name => "Opstartitems";

    private static readonly (string Hive, string Key)[] RunKeys =
    {
        ("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        ("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    };

    public void Scan(SystemScanContext ctx, CancellationToken ct)
    {
        // Elk onderdeel los, zodat één ontoegankelijke sleutel de rest niet stopt
        Safe(ctx, "Run-sleutels", () => ScanRunKeys(ctx));
        Safe(ctx, "Opstartmappen", () => ScanStartupFolders(ctx));
        Safe(ctx, "Winlogon", () => ScanWinlogon(ctx));
        Safe(ctx, "IFEO", () => ScanIfeo(ctx));
        Safe(ctx, "AppInit", () => ScanAppInit(ctx));
        Safe(ctx, "Beleid", () => ScanPolicies(ctx));
    }

    private static void Safe(SystemScanContext ctx, string part, Action a)
    {
        try
        {
            a();
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            ctx.Errors.Add($"Opstartitems/{part}: geen toegang ({ex.Message})");
        }
    }

    private static void ScanRunKeys(SystemScanContext ctx)
    {
        foreach (var (hive, keyPath) in RunKeys)
        {
            using var key = RegistryUtil.Open(hive, keyPath);
            if (key == null) continue;
            foreach (var name in key.GetValueNames())
            {
                var cmd = key.GetValue(name) as string;
                if (string.IsNullOrWhiteSpace(cmd)) continue;
                var exe = PathUtil.ExtractExecutable(cmd);
                ctx.AddFile(exe);
                var eval = ctx.Evaluate(cmd, exe);
                if (eval == null) continue;
                ctx.Add(new Detection
                {
                    Kind = DetectionKind.RegistryValue,
                    Category = ThreatCategory.Suspicious,
                    Severity = eval.Value.Severity,
                    Name = eval.Value.Name,
                    Engine = "Heuristiek",
                    Location = RegistryUtil.Display(hive, keyPath, name),
                    Details = eval.Value.Reason + "  →  " + cmd,
                    FilePath = exe,
                    RegHive = hive,
                    RegKey = keyPath,
                    RegValueName = name,
                });
            }
        }
    }

    private static void ScanStartupFolders(SystemScanContext ctx)
    {
        foreach (var folder in new[]
                 {
                     Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                     Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                 })
        {
            if (!Directory.Exists(folder)) continue;
            foreach (var file in Directory.EnumerateFiles(folder))
            {
                ctx.AddFile(file);
                if (!file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)) continue;
                var (target, args) = ShortcutReader.Read(file);
                if (target == null) continue;
                ctx.AddFile(target);
                var cmd = $"\"{target}\" {args}".Trim();
                var eval = ctx.Evaluate(cmd, target);
                if (eval == null) continue;
                ctx.Add(new Detection
                {
                    Kind = DetectionKind.File,
                    Category = ThreatCategory.Suspicious,
                    Severity = eval.Value.Severity,
                    Name = eval.Value.Name,
                    Engine = "Heuristiek",
                    Location = file,
                    FilePath = file,
                    Details = eval.Value.Reason + "  →  " + cmd,
                });
            }
        }
    }

    private static void ScanWinlogon(SystemScanContext ctx)
    {
        const string key = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        using (var k = RegistryUtil.Open("HKLM", key))
        {
            if (k != null)
            {
                var shell = (k.GetValue("Shell") as string)?.Trim();
                if (shell != null && !shell.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase)
                    && !shell.Equals(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), StringComparison.OrdinalIgnoreCase))
                {
                    ctx.AddFile(PathUtil.ExtractExecutable(shell));
                    ctx.Add(Pum("PUM.Hijack.Shell", Severity.High, "HKLM", key, "Shell", "explorer.exe",
                        "Windows-shell is vervangen: " + shell));
                }

                var userinit = (k.GetValue("Userinit") as string)?.Trim().TrimEnd(',');
                var expected = Path.Combine(Environment.SystemDirectory, "userinit.exe");
                if (userinit != null && !userinit.Equals(expected, StringComparison.OrdinalIgnoreCase)
                    && !userinit.Equals("userinit.exe", StringComparison.OrdinalIgnoreCase))
                {
                    foreach (var part in userinit.Split(','))
                        ctx.AddFile(PathUtil.ExtractExecutable(part));
                    ctx.Add(Pum("PUM.Hijack.Userinit", Severity.High, "HKLM", key, "Userinit", expected + ",",
                        "Userinit start extra programma's: " + userinit));
                }
            }
        }

        // Shell-waarde onder HKCU hoort niet te bestaan
        using var cu = RegistryUtil.Open("HKCU", @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon");
        if (cu?.GetValue("Shell") is string cuShell && cuShell.Length > 0)
        {
            ctx.AddFile(PathUtil.ExtractExecutable(cuShell));
            ctx.Add(Pum("PUM.Hijack.UserShell", Severity.High, "HKCU", @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", null,
                "Gebruikersshell is vervangen: " + cuShell));
        }
    }

    private static void ScanIfeo(SystemScanContext ctx)
    {
        const string root = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        using var k = RegistryUtil.Open("HKLM", root);
        if (k == null) return;
        foreach (var sub in k.GetSubKeyNames())
        {
            using var s = k.OpenSubKey(sub);
            if (s?.GetValue("Debugger") is not string dbg || dbg.Length == 0) continue;
            var exe = PathUtil.ExtractExecutable(dbg);
            if (exe != null && File.Exists(exe) && Authenticode.IsSigned(exe)) continue; // bijv. Process Explorer
            ctx.AddFile(exe);
            ctx.Add(Pum("PUM.Hijack.IFEO", Severity.Medium, "HKLM", root + "\\" + sub, "Debugger", null,
                $"Starten van {sub} wordt omgeleid naar: {dbg}"));
        }
    }

    private static void ScanAppInit(SystemScanContext ctx)
    {
        foreach (var key in new[]
                 {
                     @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
                     @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
                 })
        {
            using var k = RegistryUtil.Open("HKLM", key);
            if (k == null) continue;
            var dlls = (k.GetValue("AppInit_DLLs") as string)?.Trim();
            var load = k.GetValue("LoadAppInit_DLLs") is int i ? i : 0;
            if (string.IsNullOrEmpty(dlls) || load != 1) continue;
            foreach (var d in dlls.Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries)) ctx.AddFile(d);
            ctx.Add(Pum("PUM.Hijack.AppInitDLLs", Severity.Medium, "HKLM", key, "AppInit_DLLs", "",
                "DLL's worden in elk programma geladen: " + dlls));
        }
    }

    private static void ScanPolicies(SystemScanContext ctx)
    {
        var checks = new (string Hive, string Key, string Value, string Name)[]
        {
            ("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", "PUM.Optional.DisableTaskMgr"),
            ("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", "PUM.Optional.DisableTaskMgr"),
            ("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", "PUM.Optional.DisableRegedit"),
            ("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", "PUM.Optional.DisableRegedit"),
            ("HKCU", @"Software\Policies\Microsoft\Windows\System", "DisableCMD", "PUM.Optional.DisableCMD"),
            ("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoFolderOptions", "PUM.Optional.NoFolderOptions"),
            ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", "PUM.Optional.DisableDefender"),
            ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", "PUM.Optional.DisableDefenderRealtime"),
        };
        foreach (var c in checks)
        {
            using var k = RegistryUtil.Open(c.Hive, c.Key);
            if (k?.GetValue(c.Value) is int v && v != 0)
            {
                ctx.Add(Pum(c.Name, Severity.Medium, c.Hive, c.Key, c.Value, null,
                    $"Beleid {c.Value} = {v} blokkeert een Windows-onderdeel."));
            }
        }
    }

    internal static Detection Pum(string name, Severity sev, string hive, string key, string value, string? reset, string details) => new()
    {
        Kind = DetectionKind.RegistryValue,
        Category = ThreatCategory.PUM,
        Severity = sev,
        Name = name,
        Engine = "Heuristiek",
        Location = RegistryUtil.Display(hive, key, value),
        Details = details,
        RegHive = hive,
        RegKey = key,
        RegValueName = value,
        ResetValue = reset,
    };
}

/// <summary>Leest doel en argumenten van een .lnk-snelkoppeling via WScript.Shell.</summary>
public static class ShortcutReader
{
    public static (string? Target, string Args) Read(string lnkPath)
    {
        try
        {
            var type = Type.GetTypeFromProgID("WScript.Shell");
            if (type == null) return (null, "");
            dynamic shell = Activator.CreateInstance(type)!;
            try
            {
                dynamic sc = shell.CreateShortcut(lnkPath);
                string target = sc.TargetPath;
                string args = sc.Arguments;
                return (string.IsNullOrEmpty(target) ? null : target, args ?? "");
            }
            finally
            {
                System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell);
            }
        }
        catch
        {
            return (null, "");
        }
    }
}
