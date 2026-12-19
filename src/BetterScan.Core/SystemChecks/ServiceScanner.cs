namespace BetterScan.Core;

/// <summary>Services en drivers die vanaf een gebruikersmap draaien zonder handtekening.</summary>
public sealed class ServiceScanner : ISystemScanner
{
    public string Name => "Services en drivers";

    public const string ServicesKey = @"SYSTEM\CurrentControlSet\Services";

    public void Scan(SystemScanContext ctx, CancellationToken ct)
    {
        using var root = RegistryUtil.Open("HKLM", ServicesKey);
        if (root == null) return;
        foreach (var name in root.GetSubKeyNames())
        {
            ct.ThrowIfCancellationRequested();
            using var svc = root.OpenSubKey(name);
            if (svc?.GetValue("ImagePath", null, Microsoft.Win32.RegistryValueOptions.DoNotExpandEnvironmentNames) is not string imagePath) continue;
            var type = svc.GetValue("Type") is int t ? t : 0;
            var start = svc.GetValue("Start") is int s ? s : 3;
            var exe = PathUtil.ExtractExecutable(imagePath);
            ctx.AddFile(exe);
            if (start == 4) continue; // uitgeschakeld

            var pattern = CommandAnalyzer.Analyze(imagePath);
            string? detName = null;
            string? reason = null;
            if (pattern != null)
            {
                detName = pattern.Value.Name;
                reason = "Service voert een verdacht commando uit.";
            }
            else if (exe != null && File.Exists(exe) && PathUtil.IsUserWritable(exe) && !Authenticode.IsSigned(exe))
            {
                var isDriver = (type & 0x3) != 0;
                detName = isDriver ? "Suspicious.UnsignedDriver" : "Suspicious.UnsignedService";
                reason = (isDriver ? "Driver" : "Service") + " draait zonder handtekening vanaf een gebruikersmap.";
            }
            if (detName == null) continue;

            var display = svc.GetValue("DisplayName") as string ?? name;
            ctx.Add(new Detection
            {
                Kind = DetectionKind.Service,
                Category = ThreatCategory.Suspicious,
                Severity = Severity.High,
                Name = detName,
                Engine = "Heuristiek",
                Location = $"{display} ({name})",
                FilePath = exe,
                Details = reason + "  →  " + imagePath,
                RegHive = "HKLM",
                RegKey = ServicesKey + "\\" + name,
                RegValueName = "Start",
                Extra = name,
            });
        }
    }
}
