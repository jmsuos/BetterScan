using System.Text;

namespace BetterScan.Core;

public static class ReportStore
{
    private static string FileFor(ScanReport r) => Path.Combine(AppPaths.Reports, $"{r.Started:yyyyMMdd_HHmmss}_{r.Id[..8]}.json");

    public static void Save(ScanReport report) => Json.Save(FileFor(report), report);

    public static List<ScanReport> List()
    {
        var list = new List<ScanReport>();
        foreach (var f in Directory.EnumerateFiles(AppPaths.Reports, "*.json"))
        {
            try
            {
                var r = Json.Load<ScanReport>(f);
                if (r != null) list.Add(r);
            }
            catch
            {
            }
        }
        return list.OrderByDescending(r => r.Started).ToList();
    }

    public static void Delete(ScanReport report)
    {
        var f = FileFor(report);
        if (File.Exists(f)) File.Delete(f);
    }

    public static string ToText(ScanReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("BetterScan scanrapport");
        sb.AppendLine("======================");
        sb.AppendLine($"Type:         {r.TypeLabel}{(r.Cancelled ? " (afgebroken)" : "")}");
        sb.AppendLine($"Gestart:      {r.Started:dd-MM-yyyy HH:mm:ss}");
        sb.AppendLine($"Duur:         {r.DurationLabel}");
        sb.AppendLine($"Bestanden:    {r.FilesScanned:N0}");
        sb.AppendLine($"Engines:      {string.Join(", ", r.Engines)}");
        if (r.Targets.Count > 0) sb.AppendLine($"Doelen:       {string.Join("; ", r.Targets)}");
        sb.AppendLine($"Detecties:    {r.Detections.Count}");
        sb.AppendLine();
        foreach (var d in r.Detections)
        {
            sb.AppendLine($"[{d.CategoryLabel}/{d.Severity}] {d.Name}  ({d.KindLabel}, {d.Engine})");
            sb.AppendLine($"    {d.Location}");
            if (!string.IsNullOrEmpty(d.Details)) sb.AppendLine($"    {d.Details}");
            if (d.Sha256 != null) sb.AppendLine($"    SHA256: {d.Sha256}");
            sb.AppendLine($"    Status: {d.Status}");
        }
        if (r.Errors.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Meldingen:");
            foreach (var e in r.Errors) sb.AppendLine("  " + e);
        }
        return sb.ToString();
    }
}
