namespace BetterScan.Core;

public static class PathUtil
{
    private static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    private static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    private static readonly string UsersRoot = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ?? @"C:\Users";

    /// <summary>
    /// Locaties waar normale gebruikers (en dus malware zonder adminrechten) kunnen schrijven.
    /// Legitieme software staat meestal in Program Files of Windows.
    /// </summary>
    public static bool IsUserWritable(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        var p = path.Replace('/', '\\');
        if (p.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase)) return true;
        if (p.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)) return true;
        if (p.StartsWith(Path.Combine(UsersRoot, "Public") + "\\", StringComparison.OrdinalIgnoreCase)) return true;
        if (p.StartsWith(Path.Combine(WinDir, "Temp") + "\\", StringComparison.OrdinalIgnoreCase)) return true;
        if (p.StartsWith(ProgramData + "\\", StringComparison.OrdinalIgnoreCase))
        {
            // Bekende legitieme ProgramData-mappen overslaan
            var rest = p[(ProgramData.Length + 1)..];
            return !rest.StartsWith(@"Microsoft\", StringComparison.OrdinalIgnoreCase)
                && !rest.StartsWith(@"Package Cache\", StringComparison.OrdinalIgnoreCase);
        }
        // Rechtstreeks in de gebruikersmap (bijv. C:\Users\jan\x.exe) of Downloads
        if (p.StartsWith(UsersRoot + "\\", StringComparison.OrdinalIgnoreCase))
            return p.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)
                || p.Count(c => c == '\\') <= 3;
        return false;
    }

    /// <summary>Haalt het uitvoerbare bestand uit een commandoregel (Run-sleutel, taak, service).</summary>
    public static string? ExtractExecutable(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var cmd = Environment.ExpandEnvironmentVariables(command.Trim());

        if (cmd.StartsWith(@"\??\")) cmd = cmd[4..];
        if (cmd.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            cmd = Path.Combine(WinDir, cmd[12..]);
        else if (cmd.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)
              || cmd.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase))
            cmd = Path.Combine(WinDir, cmd);

        string candidate;
        if (cmd.StartsWith('"'))
        {
            var end = cmd.IndexOf('"', 1);
            candidate = end > 1 ? cmd[1..end] : cmd.Trim('"');
            return Normalize(candidate);
        }

        // Zonder quotes: probeer steeds langere stukken tot er een bestaand bestand is
        var parts = cmd.Split(' ');
        var acc = "";
        for (var i = 0; i < parts.Length; i++)
        {
            acc = i == 0 ? parts[0] : acc + " " + parts[i];
            var n = Normalize(acc);
            if (n != null && File.Exists(n)) return n;
            if (n != null && !Path.HasExtension(n) && File.Exists(n + ".exe")) return n + ".exe";
        }
        // Niet gevonden: neem het eerste woord (zonder argumenten)
        var first = parts[0].Split(',')[0];
        return Normalize(first);
    }

    private static string? Normalize(string path)
    {
        path = path.Trim().Trim('"').TrimEnd(',');
        if (path.Length == 0) return null;
        try
        {
            if (!Path.IsPathRooted(path))
            {
                // Alleen een bestandsnaam: zoek in System32 / Windows
                foreach (var dir in new[] { Environment.SystemDirectory, WinDir })
                {
                    var full = Path.Combine(dir, path);
                    if (File.Exists(full)) return full;
                    if (!Path.HasExtension(full) && File.Exists(full + ".exe")) return full + ".exe";
                }
                return path;
            }
            return Path.GetFullPath(path);
        }
        catch
        {
            return null;
        }
    }

    public static bool IsUnder(string path, string folder)
    {
        folder = folder.TrimEnd('\\');
        return path.Equals(folder, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(folder + "\\", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>Herkent verdachte patronen in opstartcommando's (fileless malware, droppers).</summary>
public static class CommandAnalyzer
{
    public static (string Name, Severity Severity)? Analyze(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var c = command.ToLowerInvariant();

        bool isPs = c.Contains("powershell") || c.Contains("pwsh");
        if (isPs)
        {
            if (System.Text.RegularExpressions.Regex.IsMatch(c, @"\s-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[a-z0-9+/=]{40,}"))
                return ("Suspicious.EncodedPowerShell", Severity.High);
            if (c.Contains("downloadstring") || c.Contains("downloadfile") || c.Contains("net.webclient")
                || c.Contains("invoke-webrequest") || c.Contains("iwr ") || c.Contains("start-bitstransfer")
                || ((c.Contains("iex") || c.Contains("invoke-expression")) && c.Contains("http")))
                return ("Suspicious.PowerShellDownloader", Severity.High);
            if (c.Contains("frombase64string"))
                return ("Suspicious.PowerShellObfuscation", Severity.High);
            if ((c.Contains("-w hidden") || c.Contains("-windowstyle hidden")) && PathUtil.IsUserWritable(command))
                return ("Suspicious.HiddenPowerShell", Severity.Medium);
        }
        if (c.Contains("mshta") && (c.Contains("http") || c.Contains("javascript:") || c.Contains("vbscript:")))
            return ("Suspicious.MshtaLauncher", Severity.High);
        if (c.Contains("rundll32") && c.Contains("javascript:"))
            return ("Suspicious.Rundll32Script", Severity.High);
        if (c.Contains("regsvr32") && (c.Contains("/i:http") || c.Contains("scrobj")))
            return ("Suspicious.Regsvr32Launcher", Severity.High);
        if (c.Contains("certutil") && (c.Contains("-urlcache") || c.Contains("-decode")))
            return ("Suspicious.CertutilDownloader", Severity.High);
        if ((c.Contains("wscript") || c.Contains("cscript")) && PathUtil.IsUserWritable(command)
            && (c.Contains(".js") || c.Contains(".vbs") || c.Contains(".jse") || c.Contains(".vbe") || c.Contains(".wsf")))
            return ("Suspicious.ScriptAutorun", Severity.Medium);
        return null;
    }
}
