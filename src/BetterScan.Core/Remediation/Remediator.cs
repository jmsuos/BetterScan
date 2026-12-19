using System.Diagnostics;
using Microsoft.Win32;

namespace BetterScan.Core;

public sealed record RemediationResult(Detection Detection, bool Success, string Message, bool RebootRequired = false);

/// <summary>Verwijdert gedetecteerde items (met back-up in quarantaine) en kan ze herstellen.</summary>
public static class Remediator
{
    public static async Task<List<RemediationResult>> RemediateAsync(IEnumerable<Detection> detections, IProgress<string>? progress = null)
    {
        var list = detections.ToList();
        var results = new List<RemediationResult>();

        // Eerst kwaadaardige processen stoppen, anders zijn de bestanden vergrendeld
        foreach (var pid in list.SelectMany(d => d.ProcessIds).Distinct())
        {
            progress?.Report($"Proces {pid} stoppen…");
            try { ProcessScanner.Kill(pid); } catch { }
        }

        foreach (var d in list)
        {
            progress?.Report($"{d.Name}: {d.Location}");
            try
            {
                var r = await RemediateOneAsync(d);
                d.Status = r.Message;
                results.Add(r);
            }
            catch (Exception ex)
            {
                d.Status = "Mislukt: " + ex.Message;
                results.Add(new RemediationResult(d, false, d.Status));
            }
        }
        return results;
    }

    private static QuarantineItem NewItem(Detection d) => new()
    {
        Kind = d.Kind,
        Category = d.Category,
        ThreatName = d.Name,
        Location = d.Location,
        Sha256 = d.Sha256,
        RegHive = d.RegHive,
        RegKey = d.RegKey,
        RegValueName = d.RegValueName,
        Extra = d.Extra,
    };

    private static async Task<RemediationResult> RemediateOneAsync(Detection d)
    {
        var item = NewItem(d);
        switch (d.Kind)
        {
            case DetectionKind.File:
            case DetectionKind.Process:
            {
                var path = d.FilePath ?? d.Location;
                if (!File.Exists(path))
                    return new RemediationResult(d, d.Kind == DetectionKind.Process, d.Kind == DetectionKind.Process ? "Proces gestopt" : "Bestand bestaat niet meer");
                QuarantineStore.QuarantineFile(item, path);
                return item.PendingReboot
                    ? new RemediationResult(d, true, "In quarantaine (verwijderd na herstart)", true)
                    : new RemediationResult(d, true, "In quarantaine");
            }

            case DetectionKind.RegistryValue:
            {
                using var key = RegistryUtil.Open(d.RegHive!, d.RegKey!, writable: true)
                                ?? throw new InvalidOperationException("Registersleutel niet gevonden of geen toegang.");
                var backup = RegistryUtil.Backup(key, d.RegValueName ?? "");
                if (backup == null) return new RemediationResult(d, true, "Waarde bestaat niet meer");
                item.RegValueKind = backup.Value.Kind;
                item.RegValueData = backup.Value.Data;
                if (d.ResetValue != null)
                {
                    key.SetValue(d.RegValueName ?? "", d.ResetValue, RegistryValueKind.String);
                    item.Extra = "reset";
                }
                else
                {
                    key.DeleteValue(d.RegValueName ?? "", throwOnMissingValue: false);
                }
                QuarantineStore.Save(item);
                return new RemediationResult(d, true, d.ResetValue != null ? "Hersteld naar standaard" : "Verwijderd (back-up in quarantaine)");
            }

            case DetectionKind.RegistryKey:
            {
                var dir = QuarantineStore.ItemDir(item.Id);
                Directory.CreateDirectory(dir);
                item.Payload = "key.reg";
                var full = RegistryUtil.FullName(d.RegHive!, d.RegKey!);
                var (exit, output) = await ProcessRunner.CaptureAsync(ProcessRunner.SystemExe("reg.exe"),
                    new[] { "export", full, Path.Combine(dir, item.Payload), "/y", "/reg:64" });
                if (exit != 0) throw new InvalidOperationException("Back-up mislukt: " + output.Trim());
                using (var b = RegistryUtil.OpenBase(d.RegHive!))
                {
                    b.DeleteSubKeyTree(d.RegKey!, throwOnMissingSubKey: false);
                }
                QuarantineStore.Save(item);
                return new RemediationResult(d, true, "Verwijderd (back-up in quarantaine)");
            }

            case DetectionKind.ScheduledTask:
            {
                var taskFile = Path.Combine(ScheduledTaskScanner.TasksRoot, d.Location.TrimStart('\\'));
                var dir = QuarantineStore.ItemDir(item.Id);
                Directory.CreateDirectory(dir);
                item.Payload = "task.xml";
                File.Copy(taskFile, Path.Combine(dir, item.Payload), overwrite: true);
                var (exit, output) = await ProcessRunner.CaptureAsync(ProcessRunner.SystemExe("schtasks.exe"),
                    new[] { "/delete", "/tn", d.Location, "/f" });
                if (exit != 0) throw new InvalidOperationException(output.Trim());
                QuarantineStore.Save(item);
                return new RemediationResult(d, true, "Taak verwijderd (back-up in quarantaine)");
            }

            case DetectionKind.Service:
            {
                using var key = RegistryUtil.Open("HKLM", d.RegKey!, writable: true)
                                ?? throw new InvalidOperationException("Service niet gevonden.");
                var backup = RegistryUtil.Backup(key, "Start");
                item.RegValueKind = backup?.Kind ?? nameof(RegistryValueKind.DWord);
                item.RegValueData = backup?.Data ?? "2";
                item.RegValueName = "Start";
                await ProcessRunner.CaptureAsync(ProcessRunner.SystemExe("sc.exe"), new[] { "stop", d.Extra ?? "" });
                key.SetValue("Start", 4, RegistryValueKind.DWord);
                QuarantineStore.Save(item);
                return new RemediationResult(d, true, "Service gestopt en uitgeschakeld");
            }

            case DetectionKind.BrowserExtension:
            {
                if (!Directory.Exists(d.Location)) return new RemediationResult(d, true, "Extensie bestaat niet meer");
                var browserExe = d.Extra?.ToLowerInvariant() switch
                {
                    "chrome" => "chrome",
                    "edge" => "msedge",
                    "brave" => "brave",
                    "vivaldi" => "vivaldi",
                    _ => null,
                };
                if (browserExe != null && Process.GetProcessesByName(browserExe).Length > 0)
                    throw new InvalidOperationException($"Sluit {d.Extra} eerst af en probeer het opnieuw.");
                QuarantineStore.ZipDirectory(item, d.Location);
                return new RemediationResult(d, true, "Extensie in quarantaine");
            }

            case DetectionKind.HostsEntry:
            {
                var hosts = HostsScanner.HostsPath;
                var line = d.Extra ?? "";
                var lines = File.ReadAllLines(hosts).Where(l => l != line).ToArray();
                File.WriteAllLines(hosts, lines);
                QuarantineStore.Save(item);
                return new RemediationResult(d, true, "Regel verwijderd uit hosts");
            }

            case DetectionKind.DefenderExclusion:
            {
                var parts = (d.Extra ?? "").Split('|', 2);
                var param = parts[0] switch { "Paths" => "ExclusionPath", "Processes" => "ExclusionProcess", _ => "ExclusionExtension" };
                await RunMpPreference("Remove-MpPreference", param, parts.Length > 1 ? parts[1] : "");
                QuarantineStore.Save(item);
                return new RemediationResult(d, true, "Uitsluiting verwijderd");
            }

            case DetectionKind.InstalledProgram:
            {
                if (string.IsNullOrWhiteSpace(d.Extra)) throw new InvalidOperationException("Geen verwijderprogramma gevonden.");
                Process.Start(new ProcessStartInfo(ProcessRunner.SystemExe("cmd.exe"), "/c \"" + d.Extra + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                return new RemediationResult(d, true, "Verwijderprogramma gestart");
            }
        }
        throw new NotSupportedException(d.Kind.ToString());
    }

    public static async Task RestoreAsync(QuarantineItem item, bool overwrite = false)
    {
        switch (item.Kind)
        {
            case DetectionKind.File:
            case DetectionKind.Process:
                QuarantineStore.RestoreFile(item, overwrite);
                break;

            case DetectionKind.RegistryValue:
            case DetectionKind.Service:
            {
                using var b = RegistryUtil.OpenBase(item.RegHive!);
                using var key = b.CreateSubKey(item.RegKey!, writable: true);
                RegistryUtil.Restore(key, item.RegValueName ?? "", item.RegValueKind!, item.RegValueData ?? "");
                break;
            }

            case DetectionKind.RegistryKey:
            {
                var (exit, output) = await ProcessRunner.CaptureAsync(ProcessRunner.SystemExe("reg.exe"),
                    new[] { "import", Path.Combine(QuarantineStore.ItemDir(item.Id), item.Payload!), "/reg:64" });
                if (exit != 0) throw new InvalidOperationException(output.Trim());
                break;
            }

            case DetectionKind.ScheduledTask:
            {
                var (exit, output) = await ProcessRunner.CaptureAsync(ProcessRunner.SystemExe("schtasks.exe"),
                    new[] { "/create", "/tn", item.Location, "/xml", Path.Combine(QuarantineStore.ItemDir(item.Id), item.Payload!), "/f" });
                if (exit != 0) throw new InvalidOperationException(output.Trim());
                break;
            }

            case DetectionKind.BrowserExtension:
                QuarantineStore.UnzipDirectory(item);
                break;

            case DetectionKind.HostsEntry:
                File.AppendAllLines(HostsScanner.HostsPath, new[] { item.Extra ?? "" });
                break;

            case DetectionKind.DefenderExclusion:
            {
                var parts = (item.Extra ?? "").Split('|', 2);
                var param = parts[0] switch { "Paths" => "ExclusionPath", "Processes" => "ExclusionProcess", _ => "ExclusionExtension" };
                await RunMpPreference("Add-MpPreference", param, parts.Length > 1 ? parts[1] : "");
                break;
            }

            default:
                throw new NotSupportedException("Dit item kan niet hersteld worden.");
        }
        QuarantineStore.Delete(item);
    }

    private static async Task RunMpPreference(string cmdlet, string param, string value)
    {
        var escaped = value.Replace("'", "''");
        var (exit, output) = await ProcessRunner.CaptureAsync(
            Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            new[] { "-NoProfile", "-NonInteractive", "-Command", $"{cmdlet} -{param} '{escaped}' -ErrorAction Stop" });
        if (exit != 0) throw new InvalidOperationException(output.Trim());
    }
}
