using System.Net;

namespace BetterScan.Core;

/// <summary>Hosts-bestand: omleidingen en het blokkeren van beveiligings-/updatesites.</summary>
public sealed class HostsScanner : ISystemScanner
{
    public string Name => "Hosts-bestand";

    public static string HostsPath => Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");

    private static readonly string[] ProtectedDomains =
    {
        "windowsupdate.com", "update.microsoft.com", "download.microsoft.com", "wdcp.microsoft.com",
        "malwarebytes.com", "kaspersky.com", "eset.com", "avast.com", "avg.com", "bitdefender.com",
        "norton.com", "mcafee.com", "sophos.com", "trendmicro.com", "virustotal.com", "clamav.net",
        "abuse.ch", "github.com", "f-secure.com",
    };

    public void Scan(SystemScanContext ctx, CancellationToken ct)
    {
        if (!File.Exists(HostsPath)) return;
        string[] lines;
        try
        {
            lines = File.ReadAllLines(HostsPath);
        }
        catch (Exception ex)
        {
            ctx.Errors.Add("Hosts-bestand: " + ex.Message);
            return;
        }

        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var hash = line.IndexOf('#');
            var content = hash > 0 ? line[..hash].Trim() : line;
            var parts = content.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !IPAddress.TryParse(parts[0], out var ip)) continue;

            var isNull = IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);
            var protectedHit = parts.Skip(1).FirstOrDefault(h =>
                ProtectedDomains.Any(d => h.Equals(d, StringComparison.OrdinalIgnoreCase) || h.EndsWith("." + d, StringComparison.OrdinalIgnoreCase)));

            string? det = null;
            var sev = Severity.Medium;
            var details = "";
            if (protectedHit != null)
            {
                det = isNull ? "PUM.Hijack.HostsBlock" : "PUM.Hijack.HostsRedirect";
                sev = Severity.High;
                details = (isNull ? "Blokkeert " : "Leidt om: ") + protectedHit + " (beveiliging/updates)";
            }
            else if (!isNull)
            {
                var priv = IsPrivate(ip);
                det = "PUM.Hijack.HostsRedirect";
                sev = priv ? Severity.Low : Severity.Medium;
                details = $"{string.Join(", ", parts.Skip(1))} wordt omgeleid naar {ip}" + (priv ? " (lokaal netwerk, vaak bewust)" : "");
            }
            if (det == null) continue;

            ctx.Add(new Detection
            {
                Kind = DetectionKind.HostsEntry,
                Category = ThreatCategory.PUM,
                Severity = sev,
                Name = det,
                Engine = "Heuristiek",
                Location = $"hosts: {content}",
                Details = details,
                FilePath = HostsPath,
                Extra = raw,
            });
        }
    }

    private static bool IsPrivate(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length != 4) return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal;
        return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
    }
}
