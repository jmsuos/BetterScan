using System.Text.Json;

namespace BetterScan.Core;

/// <summary>
/// Chromium-browsers (Chrome, Edge, Brave, Vivaldi): extensies op de blokkeerlijst,
/// via de commandoregel of buiten de webstore geïnstalleerde extensies met brede rechten,
/// en beleid dat extensies, zoekmachine of startpagina afdwingt.
/// </summary>
public sealed class BrowserScanner : ISystemScanner
{
    public string Name => "Browsers";

    private static readonly string Local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    private static readonly (string Browser, string UserData)[] Browsers =
    {
        ("Chrome", Path.Combine(Local, @"Google\Chrome\User Data")),
        ("Edge", Path.Combine(Local, @"Microsoft\Edge\User Data")),
        ("Brave", Path.Combine(Local, @"BraveSoftware\Brave-Browser\User Data")),
        ("Vivaldi", Path.Combine(Local, @"Vivaldi\User Data")),
    };

    private static readonly (string Browser, string PolicyKey)[] Policies =
    {
        ("Chrome", @"SOFTWARE\Policies\Google\Chrome"),
        ("Edge", @"SOFTWARE\Policies\Microsoft\Edge"),
        ("Brave", @"SOFTWARE\Policies\BraveSoftware\Brave"),
    };

    private static readonly string[] BroadHosts = { "<all_urls>", "*://*/*", "http://*/*", "https://*/*" };
    private static readonly string[] PowerfulPerms = { "webRequest", "webRequestBlocking", "nativeMessaging", "proxy", "debugger", "management", "cookies" };

    public void Scan(SystemScanContext ctx, CancellationToken ct)
    {
        var blocklist = LoadBlocklist();
        foreach (var (browser, userData) in Browsers)
        {
            if (!Directory.Exists(userData)) continue;
            foreach (var profile in Directory.EnumerateDirectories(userData))
            {
                ct.ThrowIfCancellationRequested();
                if (!File.Exists(Path.Combine(profile, "Preferences"))) continue;
                try
                {
                    ScanProfile(ctx, browser, profile, blocklist);
                }
                catch (Exception ex)
                {
                    ctx.Errors.Add($"{browser} {Path.GetFileName(profile)}: {ex.Message}");
                }
            }
        }
        ScanPolicies(ctx);
    }

    private static void ScanProfile(SystemScanContext ctx, string browser, string profile, HashSet<string> blocklist)
    {
        var settings = ReadExtensionSettings(Path.Combine(profile, "Secure Preferences"));
        foreach (var kv in ReadExtensionSettings(Path.Combine(profile, "Preferences")))
            settings.TryAdd(kv.Key, kv.Value);

        var extRoot = Path.Combine(profile, "Extensions");
        var ids = new HashSet<string>(settings.Keys);
        if (Directory.Exists(extRoot))
            foreach (var d in Directory.EnumerateDirectories(extRoot)) ids.Add(Path.GetFileName(d));

        foreach (var id in ids)
        {
            settings.TryGetValue(id, out var info);
            var location = info.Location;
            if (location is 5 or 10) continue; // ingebouwde componenten

            var extDir = info.Path != null && Path.IsPathRooted(info.Path) ? info.Path : Path.Combine(extRoot, id);
            var manifest = FindManifest(extDir);
            var (name, perms) = manifest != null ? ReadManifest(manifest) : (id, new List<string>());
            var label = $"{browser} ({Path.GetFileName(profile)}): {name}";

            string? det = null;
            var sev = Severity.Medium;
            var cat = ThreatCategory.Suspicious;
            string reason = "";

            if (blocklist.Contains(id))
            {
                det = "PUP.Optional.BrowserExtension";
                cat = ThreatCategory.PUP;
                sev = Severity.High;
                reason = "Extensie staat op de blokkeerlijst.";
            }
            else if (location == 8)
            {
                det = "Suspicious.CommandLineExtension";
                sev = Severity.High;
                reason = "Extensie geladen via de commandoregel (bekende adware-techniek).";
            }
            else if (location is 2 or 3 or 6 && !info.FromWebstore && IsBroad(perms))
            {
                det = "Suspicious.ExternalExtension";
                reason = "Extensie buiten de webstore geïnstalleerd met toegang tot alle websites.";
            }
            else if (location == 4 && info.Path != null && PathUtil.IsUserWritable(info.Path) && IsBroad(perms))
            {
                det = "Suspicious.UnpackedExtension";
                sev = Severity.Low;
                reason = "Uitgepakte (ontwikkelaars-)extensie met toegang tot alle websites.";
            }
            if (det == null) continue;

            ctx.Add(new Detection
            {
                Kind = DetectionKind.BrowserExtension,
                Category = cat,
                Severity = sev,
                Name = det,
                Engine = "Heuristiek",
                Location = Directory.Exists(extDir) ? extDir : label,
                Details = $"{label}  [{id}]  {reason}",
                Extra = browser,
            });
        }
    }

    private static bool IsBroad(List<string> perms) =>
        perms.Any(p => BroadHosts.Contains(p)) && perms.Any(p => PowerfulPerms.Contains(p));

    private static void ScanPolicies(SystemScanContext ctx)
    {
        foreach (var hive in new[] { "HKLM", "HKCU" })
        {
            foreach (var (browser, key) in Policies)
            {
                using (var force = RegistryUtil.Open(hive, key + @"\ExtensionInstallForcelist"))
                {
                    if (force != null)
                    {
                        foreach (var v in force.GetValueNames())
                        {
                            var data = force.GetValue(v) as string ?? "";
                            var url = data.Contains(';') ? data[(data.IndexOf(';') + 1)..] : "";
                            var official = url.Length == 0
                                || url.Contains("clients2.google.com", StringComparison.OrdinalIgnoreCase)
                                || url.Contains("edge.microsoft.com", StringComparison.OrdinalIgnoreCase);
                            ctx.Add(new Detection
                            {
                                Kind = DetectionKind.RegistryValue,
                                Category = ThreatCategory.PUM,
                                Severity = official ? Severity.Low : Severity.Medium,
                                Name = "PUM.Optional.ForcedExtension",
                                Engine = "Heuristiek",
                                Location = RegistryUtil.Display(hive, key + @"\ExtensionInstallForcelist", v),
                                Details = $"{browser}: extensie wordt via beleid afgedwongen: {data}" +
                                          (official ? " (kan legitiem zijn op een werkcomputer)" : " (buiten de officiële store!)"),
                                RegHive = hive,
                                RegKey = key + @"\ExtensionInstallForcelist",
                                RegValueName = v,
                            });
                        }
                    }
                }

                using var pol = RegistryUtil.Open(hive, key);
                if (pol == null) continue;
                foreach (var val in new[] { "DefaultSearchProviderSearchURL", "HomepageLocation", "NewTabPageLocation" })
                {
                    if (pol.GetValue(val) is not string s || s.Length == 0) continue;
                    ctx.Add(new Detection
                    {
                        Kind = DetectionKind.RegistryValue,
                        Category = ThreatCategory.PUM,
                        Severity = Severity.Low,
                        Name = val.StartsWith("Default") ? "PUM.Optional.SearchHijack" : "PUM.Optional.HomepageHijack",
                        Engine = "Heuristiek",
                        Location = RegistryUtil.Display(hive, key, val),
                        Details = $"{browser}: {val} afgedwongen naar {s} (kan legitiem zijn op een werkcomputer)",
                        RegHive = hive,
                        RegKey = key,
                        RegValueName = val,
                    });
                }
            }
        }
    }

    private struct ExtInfo
    {
        public int Location;
        public bool FromWebstore;
        public string? Path;
    }

    private static Dictionary<string, ExtInfo> ReadExtensionSettings(string prefsFile)
    {
        var result = new Dictionary<string, ExtInfo>();
        if (!File.Exists(prefsFile)) return result;
        try
        {
            using var fs = new FileStream(prefsFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var doc = JsonDocument.Parse(fs);
            if (!doc.RootElement.TryGetProperty("extensions", out var ext) || !ext.TryGetProperty("settings", out var settings))
                return result;
            foreach (var p in settings.EnumerateObject())
            {
                var info = new ExtInfo();
                if (p.Value.TryGetProperty("location", out var loc) && loc.ValueKind == JsonValueKind.Number) info.Location = loc.GetInt32();
                if (p.Value.TryGetProperty("from_webstore", out var fw) && fw.ValueKind is JsonValueKind.True) info.FromWebstore = true;
                if (p.Value.TryGetProperty("path", out var path) && path.ValueKind == JsonValueKind.String) info.Path = path.GetString();
                result[p.Name] = info;
            }
        }
        catch
        {
            // Bestand in gebruik of onleesbaar
        }
        return result;
    }

    private static string? FindManifest(string extDir)
    {
        if (!Directory.Exists(extDir)) return null;
        var direct = Path.Combine(extDir, "manifest.json");
        if (File.Exists(direct)) return direct;
        return Directory.EnumerateDirectories(extDir)
            .Select(d => Path.Combine(d, "manifest.json"))
            .Where(File.Exists)
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .FirstOrDefault();
    }

    private static (string Name, List<string> Perms) ReadManifest(string manifestPath)
    {
        var perms = new List<string>();
        var name = Path.GetFileName(Path.GetDirectoryName(Path.GetDirectoryName(manifestPath))) ?? "?";
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(manifestPath), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            var root = doc.RootElement;
            if (root.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String)
                name = ResolveMessage(n.GetString() ?? name, manifestPath, root);
            foreach (var prop in new[] { "permissions", "host_permissions", "optional_permissions" })
            {
                if (root.TryGetProperty(prop, out var arr) && arr.ValueKind == JsonValueKind.Array)
                    perms.AddRange(arr.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!));
            }
            if (root.TryGetProperty("content_scripts", out var cs) && cs.ValueKind == JsonValueKind.Array)
            {
                foreach (var s in cs.EnumerateArray())
                    if (s.TryGetProperty("matches", out var m) && m.ValueKind == JsonValueKind.Array)
                        perms.AddRange(m.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!));
            }
        }
        catch
        {
        }
        return (name, perms);
    }

    private static string ResolveMessage(string value, string manifestPath, JsonElement root)
    {
        if (!value.StartsWith("__MSG_") || !value.EndsWith("__")) return value;
        var key = value[6..^2];
        var dir = Path.GetDirectoryName(manifestPath)!;
        var locales = new List<string> { "en", "en_US", "nl" };
        if (root.TryGetProperty("default_locale", out var dl) && dl.ValueKind == JsonValueKind.String) locales.Insert(0, dl.GetString()!);
        foreach (var loc in locales)
        {
            var f = Path.Combine(dir, "_locales", loc, "messages.json");
            if (!File.Exists(f)) continue;
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(f));
                foreach (var p in doc.RootElement.EnumerateObject())
                {
                    if (p.Name.Equals(key, StringComparison.OrdinalIgnoreCase) && p.Value.TryGetProperty("message", out var msg))
                        return msg.GetString() ?? value;
                }
            }
            catch
            {
            }
        }
        return value;
    }

    private static HashSet<string> LoadBlocklist()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var f = AppPaths.ExtensionBlocklistFile;
        if (!File.Exists(f))
        {
            File.WriteAllText(f, "# Extensie-ID's (32 letters a-p) die altijd als PUP gemeld worden, één per regel.\r\n");
            return set;
        }
        foreach (var line in File.ReadLines(f))
        {
            var t = line.Trim();
            if (t.Length == 32 && !t.StartsWith('#')) set.Add(t);
        }
        return set;
    }
}
