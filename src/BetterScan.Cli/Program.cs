using BetterScan.Core;

// bscan — commandoregelversie van BetterScan
//   bscan update                  databases en tools bijwerken
//   bscan quick | full            snelle of volledige scan
//   bscan scan <pad> [<pad>...]   aangepaste scan
//   bscan ... --clean             gevonden (geselecteerde) items direct in quarantaine
//   bscan status                  status van de engines

var settings = SettingsStore.Load();
var cmd = args.Length > 0 ? args[0].ToLowerInvariant() : "help";
var clean = args.Contains("--clean");
using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
Console.OutputEncoding = System.Text.Encoding.UTF8;

switch (cmd)
{
    case "update":
    {
        using var um = new UpdateManager(settings, Console.WriteLine);
        return await um.UpdateAllAsync(cts.Token) ? 0 : 1;
    }
    case "build-mirror":
    {
        // Voor de GitHub Action: bscan build-mirror <uitvoermap> [--base <vorige manifest-url>] [--full] [--unsigned]
        // De privésleutel voor de handtekening komt uit de omgevingsvariabele MIRROR_SIGNING_KEY.
        var outDir = args.Length > 1 && !args[1].StartsWith("--") ? Path.GetFullPath(args[1]) : Path.GetFullPath("mirror-out");
        var bi = Array.IndexOf(args, "--base");
        var baseUrl = bi >= 0 && bi + 1 < args.Length ? args[bi + 1] : null;
        try
        {
            await MirrorBuilder.BuildAsync(outDir, baseUrl, args.Contains("--full"), args.Contains("--unsigned"), Console.WriteLine, cts.Token);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("FOUT: " + ex.Message);
            return 1;
        }
    }
    case "mirror-sign":
    {
        // bscan mirror-sign <manifest.json>: (opnieuw) ondertekenen met MIRROR_SIGNING_KEY
        try
        {
            var path = args.Length > 1 ? Path.GetFullPath(args[1]) : throw new ArgumentException("Geef het pad naar manifest.json op.");
            MirrorBuilder.SignManifest(path, MirrorBuilder.RequireSigningKey(), Console.WriteLine);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("FOUT: " + ex.Message);
            return 1;
        }
    }
    case "mirror-verify":
    {
        // bscan mirror-verify <manifest.json>: controleert manifest.json.sig zoals de client dat doet
        if (args.Length < 2) { Console.Error.WriteLine("Geef het pad naar manifest.json op."); return 2; }
        var path = Path.GetFullPath(args[1]);
        var sigPath = path + MirrorSignature.SignatureSuffix;
        var ok = File.Exists(path) && File.Exists(sigPath) && MirrorSignature.Verify(File.ReadAllBytes(path), File.ReadAllText(sigPath));
        Console.WriteLine(ok ? "Handtekening geldig." : "Handtekening ONGELDIG of ontbreekt.");
        return ok ? 0 : 1;
    }
    case "mirror-keygen":
    {
        // bscan mirror-keygen <privésleutel.pem>: nieuw sleutelpaar. De publieke sleutel komt in
        // src/BetterScan.Core/Updates/mirror-signing-keys.pem, de privésleutel in het secret MIRROR_SIGNING_KEY.
        if (args.Length < 2) { Console.Error.WriteLine("Geef een bestandsnaam voor de privésleutel op."); return 2; }
        var path = Path.GetFullPath(args[1]);
        if (File.Exists(path)) { Console.Error.WriteLine("Bestaat al: " + path); return 1; }
        var (priv, pub) = MirrorSignature.GenerateKey();
        File.WriteAllText(path, priv + "\n");
        Console.WriteLine("Privésleutel opgeslagen in " + path + " (deel deze met niemand).");
        Console.WriteLine("Publieke sleutel:");
        Console.WriteLine(pub);
        return 0;
    }
    case "status":
        Console.WriteLine($"Data:      {AppPaths.Root}");
        Console.WriteLine($"Hashes:    {HashDatabase.LoadShared().Count:N0} (bijgewerkt {settings.HashesUpdated:g})");
        Console.WriteLine($"YARA:      {(YaraEngine.IsReady ? "gereed" : "niet geïnstalleerd")} {settings.YaraVersion} ({settings.YaraRuleFiles} regelbestanden)");
        Console.WriteLine($"ClamAV:    {(ClamAvEngine.IsReady ? "gereed" : "niet geïnstalleerd")} {settings.ClamAvVersion}");
        return 0;
    case "quick":
    case "full":
    case "scan":
    {
        var req = new ScanRequest
        {
            Type = cmd == "quick" ? ScanType.Quick : cmd == "full" ? ScanType.Full : ScanType.Custom,
            Paths = args.Skip(1).Where(a => !a.StartsWith("--")).Select(Path.GetFullPath).ToList(),
        };
        if (req.Type == ScanType.Custom && req.Paths.Count == 0)
        {
            Console.WriteLine("Geef een pad op: bscan scan <pad>");
            return 2;
        }
        var lastPhase = "";
        var progress = new Progress<ScanProgress>(p =>
        {
            if (p.Phase != lastPhase)
            {
                Console.WriteLine();
                Console.WriteLine("» " + p.Phase);
                lastPhase = p.Phase;
            }
            var status = p.EngineStatus ?? (p.Total > 0 ? $"{p.Done:N0} / {p.Total:N0}" : $"{p.Done:N0}");
            if (Console.IsOutputRedirected) return;
            Console.Write($"\r  {status}   detecties: {p.Detections}".PadRight(Math.Max(10, Console.WindowWidth - 1)));
        });
        var report = await new ScanEngine(settings).RunAsync(req, progress, cts.Token);
        Console.WriteLine();
        Console.WriteLine();

        if (clean && report.Detections.Any(d => d.Selected))
        {
            var results = await Remediator.RemediateAsync(report.Detections.Where(d => d.Selected));
            foreach (var r in results) Console.WriteLine($"  {(r.Success ? "✔" : "✖")} {r.Detection.Name}: {r.Message}");
        }
        ReportStore.Save(report);
        settings.LastScan = report.Started;
        settings.LastScanSummary = $"{report.TypeLabel}: {report.Detections.Count} detecties";
        SettingsStore.Save(settings);
        Console.WriteLine(ReportStore.ToText(report));
        return report.Detections.Count > 0 ? 1 : 0;
    }
    case "quarantine":
    {
        var items = QuarantineStore.List();
        var sub = args.Length > 1 ? args[1].ToLowerInvariant() : "list";
        if (sub == "list")
        {
            foreach (var i in items) Console.WriteLine($"{i.Id[..8]}  {i.Date:dd-MM HH:mm}  {i.ThreatName,-35} {i.Location}");
            Console.WriteLine($"{items.Count} item(s)");
            return 0;
        }
        var target = args.Length > 2 ? items.Where(i => i.Id.StartsWith(args[2])).ToList() : new List<QuarantineItem>();
        foreach (var i in target)
        {
            try
            {
                if (sub == "restore") await Remediator.RestoreAsync(i, overwrite: args.Contains("--overwrite"));
                else if (sub == "delete") QuarantineStore.Delete(i);
                Console.WriteLine($"✔ {sub}: {i.Location}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"✖ {i.Location}: {ex.Message}");
            }
        }
        return 0;
    }
    default:
        Console.WriteLine("Gebruik: bscan update | status | quick | full | scan <pad>... [--clean] | quarantine [list | restore <id> | delete <id>]");
        return 0;
}
