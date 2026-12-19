namespace BetterScan.Core;

/// <summary>
/// Beschrijft wat er op de mirror staat. De mirror is een GitHub Release die dagelijks door
/// een GitHub Action wordt bijgewerkt, zodat gebruikers geen eigen abuse.ch-sleutel nodig
/// hebben en via GitHub's CDN snel downloaden.
/// </summary>
public sealed class MirrorManifest
{
    public const int CurrentFormat = 1;
    public const string ManifestFile = "manifest.json";
    public const string FullFile = "hashes-full.bin";
    public const string DeltaFile = "hashes-delta.bin";
    public const string YaraFile = "rules.yarc";

    public int Format { get; set; } = CurrentFormat;
    public DateTime Generated { get; set; }

    /// <summary>Wisselt alleen bij een nieuwe volledige versie (wekelijks); clients downloaden dan de volledige lijst.</summary>
    public string FullId { get; set; } = "";
    public int FullCount { get; set; }
    public string FullSha256 { get; set; } = "";
    public long FullSize { get; set; }

    /// <summary>Hashes die sinds de laatste volledige versie bijgekomen zijn (klein, dagelijks).</summary>
    public int DeltaCount { get; set; }
    public string DeltaSha256 { get; set; } = "";
    public long DeltaSize { get; set; }

    /// <summary>Gecompileerde regels werken alleen met precies deze YARA-versie.</summary>
    public string? YaraVersion { get; set; }
    public int YaraRuleFiles { get; set; }
    public string? YaraSha256 { get; set; }
    public long YaraSize { get; set; }
}

/// <summary>Bouwt de mirror-bestanden (gebruikt door de GitHub Action via "bscan build-mirror").</summary>
public static class MirrorBuilder
{
    private const int FullRebuildDays = 7;

    public static async Task BuildAsync(string outDir, string? previousManifestUrl, bool forceFull, bool unsigned, Action<string> log, CancellationToken ct)
    {
        var key = Environment.GetEnvironmentVariable("ABUSECH_AUTH_KEY")?.Trim();
        if (string.IsNullOrEmpty(key)) throw new InvalidOperationException("Omgevingsvariabele ABUSECH_AUTH_KEY ontbreekt.");
        // Vooraf controleren, zodat een ontbrekende sleutel niet pas na een uur downloaden opvalt
        var signingKey = unsigned ? null : RequireSigningKey();
        Directory.CreateDirectory(outDir);

        var settings = new AppSettings { AbuseChAuthKey = key, MirrorUrl = null };
        using var um = new UpdateManager(settings, log);

        var fullPath = Path.Combine(outDir, MirrorManifest.FullFile);
        var deltaPath = Path.Combine(outDir, MirrorManifest.DeltaFile);
        var manifest = new MirrorManifest { Generated = DateTime.UtcNow };

        // 1. Vorige versie ophalen (als die er is en nog geen week oud is)
        MirrorManifest? prev = null;
        if (!string.IsNullOrWhiteSpace(previousManifestUrl))
        {
            prev = await um.TryGetManifestAsync(previousManifestUrl, ct);
            log(prev == null ? "Geen vorige mirror gevonden." : $"Vorige mirror: volledig {prev.FullId}, {prev.FullCount:N0} + {prev.DeltaCount:N0} hashes.");
        }
        var full = forceFull || prev == null || IsOld(prev.FullId);
        if (!full)
        {
            var baseUrl = previousManifestUrl![..(previousManifestUrl!.LastIndexOf('/') + 1)];
            try
            {
                await um.DownloadVerifiedAsync(baseUrl + MirrorManifest.FullFile, fullPath, prev!.FullSha256, prev.FullSize, ct);
                await um.DownloadVerifiedAsync(baseUrl + MirrorManifest.DeltaFile, deltaPath, prev.DeltaSha256, prev.DeltaSize, ct);
                manifest.FullId = prev.FullId;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log("Vorige mirror niet te downloaden, volledig opnieuw: " + ex.Message);
                full = true;
            }
        }

        // 2. Volledige export (wekelijks) of verder bouwen op de vorige
        var tmp = Path.Combine(AppPaths.Temp, "mirror_export.bin");
        if (full)
        {
            log("Volledige MalwareBazaar-export downloaden…");
            var used = await um.DownloadFullExportAsync(key, tmp, ct) ?? throw new InvalidOperationException("Geen volledige export gevonden.");
            log($"{used} verwerken…");
            HashDatabase.WriteBinary(HashDatabase.ParseHex(UpdateManager.ExtractSha256(tmp)), fullPath);
            HashDatabase.WriteBinary(Array.Empty<(UInt128, UInt128)>(), deltaPath);
            manifest.FullId = DateTime.UtcNow.ToString("yyyyMMddHHmm");
        }

        // 3. Recente toevoegingen (48 uur) aan de delta toevoegen
        log("Recente toevoegingen downloaden…");
        if (!await um.DownloadExportAsync(key, "recent.csv", tmp, ct)) throw new InvalidOperationException("recent.csv niet beschikbaar.");
        var fullArr = HashDatabase.ReadBinary(fullPath);
        var recent = HashDatabase.ParseHex(UpdateManager.ExtractSha256(tmp));
        var delta = HashDatabase.ReadBinary(deltaPath).Concat(recent).Where(h => Array.BinarySearch(fullArr, h) < 0);
        manifest.DeltaCount = HashDatabase.WriteBinary(delta, deltaPath);
        manifest.FullCount = fullArr.Length;
        File.Delete(tmp);

        manifest.FullSize = new FileInfo(fullPath).Length;
        manifest.FullSha256 = FileTypes.Sha256(fullPath);
        manifest.DeltaSize = new FileInfo(deltaPath).Length;
        manifest.DeltaSha256 = FileTypes.Sha256(deltaPath);
        log($"Hashes: {manifest.FullCount:N0} volledig + {manifest.DeltaCount:N0} nieuw.");

        // 4. YARA-regels voorcompileren
        await um.EnsureYaraToolAsync(ct);
        await um.UpdateYaraRulesAsync(ct);
        var yaraOut = Path.Combine(outDir, MirrorManifest.YaraFile);
        File.Copy(AppPaths.YaraCompiled, yaraOut, overwrite: true);
        manifest.YaraVersion = settings.YaraVersion;
        manifest.YaraRuleFiles = settings.YaraRuleFiles;
        manifest.YaraSize = new FileInfo(yaraOut).Length;
        manifest.YaraSha256 = FileTypes.Sha256(yaraOut);

        var manifestPath = Path.Combine(outDir, MirrorManifest.ManifestFile);
        Json.Save(manifestPath, manifest);
        if (signingKey != null) SignManifest(manifestPath, signingKey, log);
        else log("LET OP: manifest niet ondertekend (--unsigned). Clients weigeren deze mirror.");
        log($"Mirror klaar in {outDir} (YARA {manifest.YaraVersion}, {manifest.YaraRuleFiles} regelbestanden).");
    }

    /// <summary>
    /// Leest de privésleutel uit MIRROR_SIGNING_KEY en controleert dat de bijbehorende publieke sleutel
    /// in de app staat. Anders zouden clients de mirror weigeren.
    /// </summary>
    public static string RequireSigningKey()
    {
        var pem = Environment.GetEnvironmentVariable(MirrorSignature.SigningKeyEnv)?.Trim();
        if (string.IsNullOrEmpty(pem))
            throw new InvalidOperationException($"Omgevingsvariabele {MirrorSignature.SigningKeyEnv} ontbreekt (of gebruik --unsigned voor een lokale test).");
        var pub = MirrorSignature.PublicKeyOf(pem);
        if (!MirrorSignature.TrustedKeys.Any(k => Normalize(k) == Normalize(pub)))
            throw new InvalidOperationException("De publieke sleutel bij " + MirrorSignature.SigningKeyEnv + " staat niet in mirror-signing-keys.pem: clients zouden deze mirror weigeren.");
        return pem;

        static string Normalize(string k) => string.Concat(k.Where(c => !char.IsWhiteSpace(c)));
    }

    /// <summary>Schrijft manifest.json.sig naast het manifest en controleert hem met de code van de client.</summary>
    public static void SignManifest(string manifestPath, string privateKeyPem, Action<string> log)
    {
        var bytes = File.ReadAllBytes(manifestPath);
        var sig = MirrorSignature.Sign(bytes, privateKeyPem);
        if (!MirrorSignature.Verify(bytes, sig))
            throw new InvalidOperationException("Zojuist gemaakte handtekening wordt door de client niet geaccepteerd.");
        File.WriteAllText(manifestPath + MirrorSignature.SignatureSuffix, sig + "\n");
        log("Manifest ondertekend.");
    }

    private static bool IsOld(string fullId) =>
        !DateTime.TryParseExact(fullId, "yyyyMMddHHmm", null, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var d)
        || (DateTime.UtcNow - d).TotalDays >= FullRebuildDays;
}
