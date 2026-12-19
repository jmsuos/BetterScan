namespace BetterScan.Core;

/// <summary>Malware zet zichzelf vaak in de uitsluitingen van Windows Defender.</summary>
public sealed class DefenderExclusionScanner : ISystemScanner
{
    public string Name => "Defender-uitsluitingen";

    private const string Root = @"SOFTWARE\Microsoft\Windows Defender\Exclusions";

    private static readonly HashSet<string> DangerousExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        "exe", ".exe", "dll", ".dll", "ps1", ".ps1", "bat", ".bat", "cmd", ".cmd", "vbs", ".vbs",
        "js", ".js", "scr", ".scr", "hta", ".hta", "msi", ".msi",
    };

    public void Scan(SystemScanContext ctx, CancellationToken ct)
    {
        foreach (var type in new[] { "Paths", "Processes", "Extensions" })
        {
            Microsoft.Win32.RegistryKey? k;
            try
            {
                k = RegistryUtil.Open("HKLM", Root + "\\" + type);
            }
            catch
            {
                continue;
            }
            if (k == null) continue;
            using (k)
            {
                string[] names;
                try
                {
                    names = k.GetValueNames();
                }
                catch (Exception ex)
                {
                    ctx.Errors.Add("Defender-uitsluitingen niet leesbaar: " + ex.Message);
                    continue;
                }

                foreach (var value in names)
                {
                    var expanded = Environment.ExpandEnvironmentVariables(value);
                    string? reason = null;
                    var sev = Severity.Medium;
                    switch (type)
                    {
                        case "Paths":
                            if (expanded.TrimEnd('\\').Length <= 2)
                            {
                                reason = "Een hele schijf is uitgesloten van Defender.";
                                sev = Severity.High;
                            }
                            else if (PathUtil.IsUserWritable(expanded + "\\") || IsSensitiveRoot(expanded))
                            {
                                reason = "Een gebruikersmap of systeemmap is uitgesloten van Defender.";
                            }
                            break;
                        case "Processes":
                            if (PathUtil.IsUserWritable(expanded) || expanded.Contains("powershell", StringComparison.OrdinalIgnoreCase)
                                || expanded.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase) || expanded.Contains("rundll32", StringComparison.OrdinalIgnoreCase))
                                reason = "Proces met risico is uitgesloten van Defender.";
                            break;
                        case "Extensions":
                            if (DangerousExtensions.Contains(value))
                            {
                                reason = $"Alle {value}-bestanden zijn uitgesloten van Defender.";
                                sev = Severity.High;
                            }
                            break;
                    }
                    if (reason == null) continue;
                    ctx.Add(new Detection
                    {
                        Kind = DetectionKind.DefenderExclusion,
                        Category = ThreatCategory.Suspicious,
                        Severity = sev,
                        Name = "Suspicious.DefenderExclusion",
                        Engine = "Heuristiek",
                        Location = $"Defender {type}: {value}",
                        Details = reason,
                        Extra = type + "|" + value,
                    });
                }
            }
        }
    }

    private static bool IsSensitiveRoot(string path)
    {
        var p = path.TrimEnd('\\');
        string[] roots =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.SystemDirectory,
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ?? @"C:\Users",
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        };
        return roots.Any(r => r.Equals(p, StringComparison.OrdinalIgnoreCase));
    }
}
