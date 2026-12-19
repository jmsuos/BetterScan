using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace BetterScan.Core;

/// <summary>
/// Werkt alles bij met één klik (handmatig, nooit op de achtergrond):
/// MalwareBazaar-hashes, YARA (tool + signature-base regels) en ClamAV (tool + database).
/// </summary>
public sealed class UpdateManager : IDisposable
{
    private const string SignatureBaseUrl = "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip";

    // Regelbestanden die veel valse meldingen geven of THOR-specifieke variabelen gebruiken
    private static readonly string[] SkipRuleFilePatterns = { "ext_vars", "inverse", "anomal", "cloaking", "generic_cryptors", "gen_case" };

    private readonly AppSettings _s;
    private readonly Action<string> _log;
    private readonly HttpClient _http;

    public UpdateManager(AppSettings settings, Action<string> log)
    {
        _s = settings;
        _log = log;
        _http = new HttpClient(new HttpClientHandler { AutomaticDecompression = DecompressionMethods.All })
        {
            Timeout = TimeSpan.FromMinutes(30),
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("BetterScan/1.0");
    }

    public void Dispose() => _http.Dispose();

    public async Task<bool> UpdateAllAsync(CancellationToken ct)
    {
        var ok = true;
        if (_s.UseHashes) ok &= await Step("Hash-database (MalwareBazaar)", UpdateHashesAsync, ct);
        if (_s.UseYara)
        {
            // Voorgecompileerde regels van de mirror, tenzij er eigen regels zijn (die moeten lokaal mee)
            var hasCustom = Directory.EnumerateFiles(AppPaths.YaraCustomDir, "*.yar*").Any();
            var mirrorOk = false;
            if (!hasCustom && (await GetManifestAsync(ct))?.YaraSha256 != null)
                mirrorOk = await Step("YARA (programma + regels via mirror)", UpdateYaraFromMirrorAsync, ct);
            if (!mirrorOk)
            {
                ok &= await Step("YARA-programma", EnsureYaraToolAsync, ct);
                ok &= await Step("YARA-regels (signature-base)", UpdateYaraRulesAsync, ct);
            }
        }
        if (_s.UseClamAv)
        {
            ok &= await Step("ClamAV-programma", EnsureClamAvToolAsync, ct);
            ok &= await Step("ClamAV-database", UpdateClamDbAsync, ct);
        }
        SettingsStore.Save(_s);
        _log(ok ? "✔ Alles is bijgewerkt." : "⚠ Bijwerken klaar, maar niet alles is gelukt (zie hierboven).");
        return ok;
    }

    private async Task<bool> Step(string name, Func<CancellationToken, Task> action, CancellationToken ct)
    {
        _log($"▶ {name}…");
        try
        {
            await action(ct);
            SettingsStore.Save(_s);
            return true;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log($"✖ {name}: {ex.Message}");
            return false;
        }
    }

    // ---------------- Hashes ----------------

    public async Task UpdateHashesAsync(CancellationToken ct)
    {
        var key = _s.AbuseChAuthKey?.Trim();
        if (HasMirror)
        {
            try
            {
                await UpdateHashesFromMirrorAsync(ct);
                return;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log("  Mirror niet bruikbaar: " + ex.Message);
                if (string.IsNullOrEmpty(key))
                    throw new InvalidOperationException("De mirror is niet bereikbaar en er is geen abuse.ch Auth-Key ingesteld voor rechtstreeks downloaden.");
                _log("  Terugval: rechtstreeks bij abuse.ch downloaden (trager).");
            }
        }
        if (string.IsNullOrEmpty(key))
            throw new InvalidOperationException("Geen mirror ingesteld en geen abuse.ch Auth-Key. Vul een van beide in bij Instellingen.");

        // Volledige dump (~225 MB) alleen bij de eerste keer, na 30 dagen, of als er langer dan
        // ~2 dagen niet is bijgewerkt. Anders volstaat de 'recent'-lijst (laatste 48 uur).
        var tmp = Path.Combine(AppPaths.Temp, "mb_export.bin");
        var needFull = !File.Exists(AppPaths.HashDb)
                       || _s.HashFullDumpUpdated == null
                       || (DateTime.Now - _s.HashFullDumpUpdated.Value).TotalDays > 30
                       || _s.HashesUpdated == null
                       || (DateTime.Now - _s.HashesUpdated.Value).TotalHours > 46;
        var replace = false;
        string? used = null;
        if (needFull)
        {
            _log("  Volledige database downloaden (eerste keer of maandelijks)…");
            try
            {
                used = await DownloadFullExportAsync(key, tmp, ct);
                replace = used != null;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException)
            {
                _log($"  Volledige dump mislukt: {ex.Message}");
                _log("  Terugval: alleen de toevoegingen van de laatste 48 uur ophalen.");
            }
        }
        else
        {
            _log("  Database is recent: alleen nieuwe hashes van de laatste 48 uur ophalen.");
        }
        if (used == null)
        {
            if (!await DownloadExportAsync(key, RecentExportName, tmp, ct))
                throw new InvalidOperationException("Geen MalwareBazaar-export beschikbaar.");
            used = RecentExportName;
        }

        _log($"  {used} inlezen en sorteren…");
        var count = await Task.Run(() =>
        {
            var hashes = ExtractSha256(tmp);
            return HashDatabase.Build(hashes, AppPaths.HashDb, mergeExisting: !replace);
        }, ct);
        File.Delete(tmp);

        _s.HashCount = count;
        _s.HashesUpdated = DateTime.Now;
        if (replace) _s.HashFullDumpUpdated = DateTime.Now;
        _log($"  {count:N0} malware-hashes in de database{(replace ? "" : " (recente toevoegingen samengevoegd)")}.");
    }

    private const string ExportBase = "https://mb-api.abuse.ch/v2/files/exports/";
    private const string RecentExportName = "recent.csv";
    // Alleen-SHA256-lijsten eerst (veel kleiner), de complete CSV (~225 MB) als laatste
    private static readonly string[] FullExportNames =
    {
        "full_sha256.txt.zip", "sha256_full.txt.zip", "full_sha256.zip", "full_sha256.txt", "sha256.txt.zip",
        "full.csv.zip", "full.csv",
    };
    private const long SegmentThreshold = 16L * 1024 * 1024;
    private const int MaxSegments = 6;

    /// <summary>
    /// Downloadt een export. abuse.ch verbreekt lange verbindingen na ~9 MB, dus grote
    /// bestanden worden in 4 delen tegelijk opgehaald (HTTP Range). Elk deel hervat
    /// zichzelf zolang er voortgang is.
    /// </summary>
    /// <summary>Probeert de volledige exports (klein naar groot). Retourneert de gebruikte naam of null.</summary>
    internal async Task<string?> DownloadFullExportAsync(string key, string dest, CancellationToken ct)
    {
        foreach (var name in FullExportNames)
        {
            if (await DownloadExportAsync(key, name, dest, ct)) return name;
        }
        return null;
    }

    internal async Task<bool> DownloadExportAsync(string key, string name, string dest, CancellationToken ct)
    {
        var url = ExportBase + Uri.EscapeDataString(key) + "/" + name;
        if (File.Exists(dest)) File.Delete(dest);

        // Eerste byte opvragen: bestaat het bestand, hoe groot is het, kan hervatten?
        long? total;
        bool ranges;
        using (var probe = new HttpRequestMessage(HttpMethod.Get, url))
        {
            probe.Headers.Range = new RangeHeaderValue(0, 0);
            using var resp = await _http.SendAsync(probe, HttpCompletionOption.ResponseHeadersRead, ct);
            if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                throw new InvalidOperationException("abuse.ch weigert de Auth-Key (401/403). Controleer de sleutel bij Instellingen.");
            if (resp.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone or HttpStatusCode.BadRequest) return false;
            resp.EnsureSuccessStatusCode();
            ranges = resp.StatusCode == HttpStatusCode.PartialContent && resp.Content.Headers.ContentRange?.Length != null;
            total = ranges ? resp.Content.Headers.ContentRange!.Length : resp.Content.Headers.ContentLength;
        }

        _log($"  {name} gevonden" + (total is long t ? $" ({t / 1048576.0:N0} MB)" : "") + ".");
        if (!ranges || total is null || total < SegmentThreshold)
        {
            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                    resp.EnsureSuccessStatusCode();
                    await DownloadAsync(resp, dest, ct);
                    return true;
                }
                catch (Exception ex) when (ex is HttpRequestException or IOException && !ct.IsCancellationRequested && attempt < 4)
                {
                    await Task.Delay(TimeSpan.FromSeconds(2 * attempt), ct);
                }
            }
        }

        var size = total.Value;
        var parts = (int)Math.Clamp(size / SegmentThreshold, 1, MaxSegments);
        var segment = size / parts;
        var partFiles = Enumerable.Range(0, parts).Select(i => $"{dest}.part{i}").ToList();
        long received = 0;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        long lastLogMs = 0;
        var logGate = new object();
        void OnBytes(long n)
        {
            var now = Interlocked.Add(ref received, n);
            lock (logGate)
            {
                if (sw.ElapsedMilliseconds - lastLogMs < 1500 && now < size) return;
                lastLogMs = sw.ElapsedMilliseconds;
            }
            var mbps = now / 1048576.0 / Math.Max(0.5, sw.Elapsed.TotalSeconds);
            _log($"  Downloaden… {now / 1048576.0:N0} / {size / 1048576.0:N0} MB  ({mbps:N1} MB/s, {parts} verbindingen)");
        }

        try
        {
            await Task.WhenAll(Enumerable.Range(0, parts).Select(i =>
            {
                var from = i * segment;
                var to = i == parts - 1 ? size - 1 : (i + 1) * segment - 1;
                return DownloadSegmentAsync(url, partFiles[i], from, to, OnBytes, ct);
            }));

            await using (var output = File.Create(dest))
            {
                foreach (var pf in partFiles)
                {
                    await using var input = File.OpenRead(pf);
                    await input.CopyToAsync(output, ct);
                }
            }
            if (new FileInfo(dest).Length != size) throw new InvalidDataException("download onvolledig");
            return true;
        }
        finally
        {
            foreach (var pf in partFiles)
            {
                try { File.Delete(pf); } catch { }
            }
        }
    }

    private async Task DownloadSegmentAsync(string url, string file, long from, long to, Action<long> onBytes, CancellationToken ct)
    {
        var length = to - from + 1;
        if (File.Exists(file)) File.Delete(file);
        var failures = 0;
        var buf = new byte[1 << 16];
        while (true)
        {
            var have = File.Exists(file) ? new FileInfo(file).Length : 0;
            if (have >= length) return;
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Range = new RangeHeaderValue(from + have, to);
                using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
                if (resp.StatusCode != HttpStatusCode.PartialContent)
                    throw new IOException($"server gaf {(int)resp.StatusCode} in plaats van een deel");
                await using var src = await resp.Content.ReadAsStreamAsync(ct);
                await using var dst = new FileStream(file, FileMode.Append, FileAccess.Write);
                int n;
                while ((n = await src.ReadAsync(buf, ct)) > 0)
                {
                    await dst.WriteAsync(buf.AsMemory(0, n), ct);
                    onBytes(n);
                }
                await dst.FlushAsync(ct);
                if (dst.Length < length) throw new IOException("verbinding afgebroken");
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException && !ct.IsCancellationRequested)
            {
                var now = File.Exists(file) ? new FileInfo(file).Length : 0;
                failures = now > have ? 0 : failures + 1;   // alleen opgeven als er niets meer binnenkomt
                if (failures >= 8) throw;
                await Task.Delay(failures == 0 ? TimeSpan.FromMilliseconds(200) : TimeSpan.FromSeconds(2 * failures), ct);
            }
        }
    }

    /// <summary>Haalt alle SHA256-hashes uit een (gezipte) CSV- of tekstexport.</summary>
    internal static List<string> ExtractSha256(string file)
    {
        var result = new List<string>();
        var rx = new Regex(@"\b[0-9a-fA-F]{64}\b", RegexOptions.Compiled);

        void FromReader(TextReader reader)
        {
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                if (line.StartsWith('#')) continue;
                // In de CSV is sha256 de tweede kolom; neem de eerste 64-hex waarde op de regel
                var m = rx.Match(line);
                if (m.Success) result.Add(m.Value.ToLowerInvariant());
            }
        }

        var isZip = false;
        using (var fs = File.OpenRead(file))
        {
            isZip = fs.Length > 2 && fs.ReadByte() == 'P' && fs.ReadByte() == 'K';
        }
        if (isZip)
        {
            using var zip = ZipFile.OpenRead(file);
            foreach (var e in zip.Entries.Where(e => e.Length > 0))
            {
                using var r = new StreamReader(e.Open());
                FromReader(r);
            }
        }
        else
        {
            using var r = new StreamReader(file);
            FromReader(r);
        }
        return result;
    }

    // ---------------- YARA ----------------

    public Task EnsureYaraToolAsync(CancellationToken ct) => EnsureYaraToolAsync(null, ct);

    /// <summary>Installeert YARA; met <paramref name="version"/> precies die versie (nodig voor voorgecompileerde regels).</summary>
    public async Task EnsureYaraToolAsync(string? version, CancellationToken ct)
    {
        if (version != null && File.Exists(AppPaths.YaraExe) && File.Exists(AppPaths.YaracExe) && _s.YaraVersion == version)
        {
            _log($"  YARA {version} is al actueel.");
            return;
        }
        var (tag, url) = await LatestGithubAsset("VirusTotal/yara", n => n.Contains("win64", StringComparison.OrdinalIgnoreCase) && n.EndsWith(".zip"), ct, version);
        if (File.Exists(AppPaths.YaraExe) && File.Exists(AppPaths.YaracExe) && _s.YaraVersion == tag)
        {
            _log($"  YARA {tag} is al actueel.");
            return;
        }
        await InstallZipTool(url, AppPaths.YaraToolDir, "yara64.exe", ct);
        _s.YaraVersion = tag;
        _log($"  YARA {tag} geïnstalleerd.");
    }

    public async Task UpdateYaraRulesAsync(CancellationToken ct)
    {
        if (!File.Exists(AppPaths.YaracExe)) throw new InvalidOperationException("YARA-programma ontbreekt.");

        var zipPath = Path.Combine(AppPaths.Temp, "signature-base.zip");
        using (var resp = await _http.GetAsync(SignatureBaseUrl, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            resp.EnsureSuccessStatusCode();
            await DownloadAsync(resp, zipPath, ct);
        }

        var rulesDir = AppPaths.YaraRulesDir;
        foreach (var f in Directory.EnumerateFiles(rulesDir)) File.Delete(f);
        using (var zip = ZipFile.OpenRead(zipPath))
        {
            foreach (var e in zip.Entries)
            {
                if (!e.FullName.Contains("/yara/") || !e.Name.EndsWith(".yar", StringComparison.OrdinalIgnoreCase)) continue;
                if (SkipRuleFilePatterns.Any(p => e.Name.Contains(p, StringComparison.OrdinalIgnoreCase))) continue;
                e.ExtractToFile(Path.Combine(rulesDir, e.Name), overwrite: true);
            }
        }
        File.Delete(zipPath);

        var candidates = Directory.EnumerateFiles(rulesDir, "*.yar")
            .Concat(Directory.EnumerateFiles(AppPaths.YaraCustomDir, "*.yar*"))
            .ToList();
        _log($"  {candidates.Count} regelbestanden controleren…");

        // Elk bestand los compileren: bestanden met fouten of externe variabelen vallen af
        var valid = new List<string>();
        var gate = new object();
        await Parallel.ForEachAsync(candidates, new ParallelOptions { MaxDegreeOfParallelism = Environment.ProcessorCount, CancellationToken = ct }, async (file, token) =>
        {
            var outFile = Path.Combine(AppPaths.Temp, Guid.NewGuid().ToString("N") + ".yarc");
            try
            {
                var (exit, _) = await ProcessRunner.CaptureAsync(AppPaths.YaracExe, new[] { "-w", file, outFile }, token);
                if (exit == 0) lock (gate) valid.Add(file);
            }
            finally
            {
                try { File.Delete(outFile); } catch { }
            }
        });

        // Alles samen compileren; dubbele regelnamen e.d. iteratief uitsluiten
        var errorRegex = new Regex(@"^(?:error: (?:rule ""[^""]*"" )?in )?(.+?)\((\d+)\)", RegexOptions.Compiled);
        var tmpOut = AppPaths.YaraCompiled + ".tmp";
        for (var attempt = 0; attempt < 60; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            var index = Path.Combine(AppPaths.YaraDir, "index.yar");
            var sb = new StringBuilder();
            foreach (var f in valid.OrderBy(x => x)) sb.AppendLine($"include \"{f.Replace('\\', '/')}\"");
            await File.WriteAllTextAsync(index, sb.ToString(), ct);

            var (exit, output) = await ProcessRunner.CaptureAsync(AppPaths.YaracExe, new[] { "-w", index, tmpOut }, ct);
            if (exit == 0)
            {
                File.Move(tmpOut, AppPaths.YaraCompiled, overwrite: true);
                _s.YaraRuleFiles = valid.Count;
                _s.YaraRulesUpdated = DateTime.Now;
                _log($"  {valid.Count} regelbestanden gecompileerd ({candidates.Count - valid.Count} overgeslagen).");
                return;
            }

            var bad = output.Split('\n')
                .Select(l => errorRegex.Match(l.Trim()))
                .Where(m => m.Success)
                .Select(m => m.Groups[1].Value.Replace('/', '\\'))
                .Select(p => valid.FirstOrDefault(v => v.Equals(p, StringComparison.OrdinalIgnoreCase)
                                                    || v.EndsWith("\\" + Path.GetFileName(p), StringComparison.OrdinalIgnoreCase)))
                .FirstOrDefault(p => p != null);
            if (bad == null) throw new InvalidOperationException("Compileren mislukt: " + output.Trim());
            valid.Remove(bad);
        }
        throw new InvalidOperationException("Te veel conflicterende regelbestanden.");
    }

    // ---------------- ClamAV ----------------

    public async Task EnsureClamAvToolAsync(CancellationToken ct)
    {
        var (tag, url) = await LatestGithubAsset("Cisco-Talos/clamav",
            n => n.EndsWith(".win.x64.zip", StringComparison.OrdinalIgnoreCase), ct);
        if (File.Exists(AppPaths.ClamScanExe) && _s.ClamAvVersion == tag)
        {
            _log($"  ClamAV {tag} is al actueel.");
            return;
        }
        await InstallZipTool(url, AppPaths.ClamToolDir, "clamscan.exe", ct);
        _s.ClamAvVersion = tag;
        _log($"  ClamAV {tag} geïnstalleerd.");
    }

    public async Task UpdateClamDbAsync(CancellationToken ct)
    {
        if (!File.Exists(AppPaths.FreshClamExe)) throw new InvalidOperationException("ClamAV-programma ontbreekt.");
        var conf = Path.Combine(AppPaths.ClamToolDir, "freshclam.conf");
        await File.WriteAllTextAsync(conf,
            $"DatabaseDirectory {AppPaths.ClamDbDir}\r\nDatabaseMirror database.clamav.net\r\nConnectTimeout 60\r\nReceiveTimeout 600\r\n", ct);
        var lastLine = "";
        var exit = await ProcessRunner.RunAsync(AppPaths.FreshClamExe,
            new[] { "--config-file=" + conf, "--datadir=" + AppPaths.ClamDbDir, "--stdout", "--no-warnings" },
            line =>
            {
                var t = line.Split('\r').Last().Trim();
                if (t.Length is > 0 and < 200 && !t.Contains('[')) { _log("  " + t); lastLine = t; }
            },
            err => { if (err.Trim().Length > 0) _log("  " + err.Trim()); }, ct);
        if (exit != 0 && !ClamAvEngine.IsReady)
            throw new InvalidOperationException("freshclam is mislukt (code " + exit + ").");
        _s.ClamDbUpdated = DateTime.Now;
    }

    // ---------------- Hulpfuncties ----------------

    private async Task<(string Tag, string Url)> LatestGithubAsset(string repo, Func<string, bool> match, CancellationToken ct, string? tag = null)
    {
        var path = tag == null ? "releases/latest" : "releases/tags/" + Uri.EscapeDataString(tag);
        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://api.github.com/repos/{repo}/{path}");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        using var resp = await _http.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
        var tagName = doc.RootElement.GetProperty("tag_name").GetString() ?? "?";
        foreach (var a in doc.RootElement.GetProperty("assets").EnumerateArray())
        {
            var name = a.GetProperty("name").GetString() ?? "";
            if (match(name)) return (tagName, a.GetProperty("browser_download_url").GetString()!);
        }
        throw new InvalidOperationException($"Geen Windows-download gevonden in {repo} {tagName}.");
    }

    // ---------------- Mirror ----------------

    private MirrorManifest? _manifest;
    private bool _manifestFetched;

    private bool HasMirror => !string.IsNullOrWhiteSpace(_s.MirrorUrl);

    private string MirrorBase => _s.MirrorUrl![..(_s.MirrorUrl!.LastIndexOf('/') + 1)];

    /// <summary>Haalt het manifest van de mirror op (één keer per update-ronde). Null als er geen mirror is of hij onbereikbaar is.</summary>
    public async Task<MirrorManifest?> GetManifestAsync(CancellationToken ct)
    {
        if (_manifestFetched) return _manifest;
        _manifestFetched = true;
        if (!HasMirror) return null;
        var m = await TryGetManifestAsync(_s.MirrorUrl!, ct);

        // Geen oudere (wel echt ondertekende) versie accepteren dan we al eens hebben gezien:
        // anders kan iemand een verouderde database terugzetten.
        if (m != null && _s.MirrorGenerated is { } seen && m.Generated < seen)
        {
            _log($"  Mirror-manifest is ouder dan het vorige ({m.Generated:u} < {seen:u}) en wordt geweigerd.");
            m = null;
        }
        if (m != null) _s.MirrorGenerated = m.Generated;
        _manifest = m;
        return _manifest;
    }

    /// <summary>Haalt manifest en handtekening op. Null als een van beide ontbreekt of de handtekening niet klopt.</summary>
    internal async Task<MirrorManifest?> TryGetManifestAsync(string url, CancellationToken ct)
    {
        try
        {
            byte[] bytes;
            using (var resp = await _http.GetAsync(url, ct))
            {
                if (!resp.IsSuccessStatusCode)
                {
                    _log($"  Mirror-manifest niet beschikbaar (HTTP {(int)resp.StatusCode}).");
                    return null;
                }
                bytes = await resp.Content.ReadAsByteArrayAsync(ct);
            }
            string? sig = null;
            using (var resp = await _http.GetAsync(url + MirrorSignature.SignatureSuffix, ct))
            {
                if (resp.IsSuccessStatusCode) sig = await resp.Content.ReadAsStringAsync(ct);
            }
            if (sig == null)
            {
                _log("  Mirror-manifest is niet ondertekend en wordt geweigerd.");
                return null;
            }
            if (!MirrorSignature.Verify(bytes, sig, _s.MirrorPublicKey))
            {
                _log("  Handtekening van het mirror-manifest klopt niet; mirror wordt geweigerd (werd hij net bijgewerkt? probeer het zo opnieuw).");
                return null;
            }
            var m = JsonSerializer.Deserialize<MirrorManifest>(bytes, Json.Options);
            return m?.Format == MirrorManifest.CurrentFormat ? m : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            _log("  Mirror niet bereikbaar: " + ex.Message);
            return null;
        }
    }

    /// <summary>Downloadt een bestand en controleert grootte en SHA256 voordat het op zijn plek komt.</summary>
    internal async Task DownloadVerifiedAsync(string url, string dest, string sha256, long size, CancellationToken ct)
    {
        var tmp = dest + ".download";
        using (var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            resp.EnsureSuccessStatusCode();
            await DownloadAsync(resp, tmp, ct);
        }
        var actualSize = new FileInfo(tmp).Length;
        var actualSha = FileTypes.Sha256(tmp);
        if (actualSize != size || !actualSha.Equals(sha256, StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(tmp);
            throw new InvalidDataException($"{Path.GetFileName(dest)}: controle mislukt (mirror werd mogelijk net bijgewerkt, probeer het zo opnieuw).");
        }
        File.Move(tmp, dest, overwrite: true);
    }

    private async Task UpdateHashesFromMirrorAsync(CancellationToken ct)
    {
        var m = await GetManifestAsync(ct) ?? throw new InvalidOperationException("manifest niet beschikbaar");
        var fullLocal = Path.Combine(AppPaths.Db, "mirror-full.bin");
        var deltaLocal = Path.Combine(AppPaths.Db, "mirror-delta.bin");
        var changed = false;

        if (_s.MirrorFullId != m.FullId || !File.Exists(fullLocal) || new FileInfo(fullLocal).Length != m.FullSize)
        {
            _log($"  Volledige database van de mirror ({m.FullSize / 1048576.0:N0} MB, {m.FullCount:N0} hashes)…");
            await DownloadVerifiedAsync(MirrorBase + MirrorManifest.FullFile, fullLocal, m.FullSha256, m.FullSize, ct);
            _s.MirrorFullId = m.FullId;
            changed = true;
        }
        if (_s.MirrorDeltaSha != m.DeltaSha256 || !File.Exists(deltaLocal))
        {
            _log($"  Nieuwe hashes sinds de laatste volledige versie ({m.DeltaCount:N0})…");
            await DownloadVerifiedAsync(MirrorBase + MirrorManifest.DeltaFile, deltaLocal, m.DeltaSha256, m.DeltaSize, ct);
            _s.MirrorDeltaSha = m.DeltaSha256;
            changed = true;
        }

        if (changed || !File.Exists(AppPaths.HashDb))
        {
            var count = await Task.Run(() => HashDatabase.WriteBinary(
                HashDatabase.ReadBinary(fullLocal).Concat(HashDatabase.ReadBinary(deltaLocal)), AppPaths.HashDb), ct);
            _s.HashCount = count;
            _log($"  {count:N0} malware-hashes in de database (mirror van {m.Generated.ToLocalTime():dd-MM HH:mm}).");
        }
        else
        {
            _log($"  Al actueel ({_s.HashCount:N0} hashes, mirror van {m.Generated.ToLocalTime():dd-MM HH:mm}).");
        }
        _s.HashesUpdated = DateTime.Now;
    }

    public async Task UpdateYaraFromMirrorAsync(CancellationToken ct)
    {
        var m = await GetManifestAsync(ct);
        if (m?.YaraVersion == null || m.YaraSha256 == null) throw new InvalidOperationException("mirror heeft geen YARA-regels");
        await EnsureYaraToolAsync(m.YaraVersion, ct);
        if (_s.MirrorYaraSha == m.YaraSha256 && File.Exists(AppPaths.YaraCompiled))
        {
            _log($"  Regels al actueel ({_s.YaraRuleFiles} regelbestanden).");
            return;
        }
        await DownloadVerifiedAsync(MirrorBase + MirrorManifest.YaraFile, AppPaths.YaraCompiled, m.YaraSha256, m.YaraSize, ct);
        _s.MirrorYaraSha = m.YaraSha256;
        _s.YaraRuleFiles = m.YaraRuleFiles;
        _s.YaraRulesUpdated = DateTime.Now;
        _log($"  {m.YaraRuleFiles} regelbestanden voorgecompileerd geladen.");
    }

    private async Task InstallZipTool(string url, string targetDir, string marker, CancellationToken ct)
    {
        var zipPath = Path.Combine(AppPaths.Temp, Path.GetFileName(new Uri(url).LocalPath));
        using (var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            resp.EnsureSuccessStatusCode();
            await DownloadAsync(resp, zipPath, ct);
        }
        var extractDir = Path.Combine(AppPaths.Temp, "extract_" + Guid.NewGuid().ToString("N"));
        ZipFile.ExtractToDirectory(zipPath, extractDir);
        var markerFile = Directory.EnumerateFiles(extractDir, marker, SearchOption.AllDirectories).FirstOrDefault()
                         ?? throw new InvalidDataException(marker + " niet gevonden in download.");
        var sourceDir = Path.GetDirectoryName(markerFile)!;

        foreach (var f in Directory.EnumerateFiles(targetDir, "*", SearchOption.AllDirectories))
        {
            if (!f.EndsWith(".conf", StringComparison.OrdinalIgnoreCase)) File.Delete(f);
        }
        CopyDirectory(sourceDir, targetDir);
        Directory.Delete(extractDir, recursive: true);
        File.Delete(zipPath);
    }

    private static void CopyDirectory(string source, string target)
    {
        Directory.CreateDirectory(target);
        foreach (var f in Directory.EnumerateFiles(source))
            File.Copy(f, Path.Combine(target, Path.GetFileName(f)), overwrite: true);
        foreach (var d in Directory.EnumerateDirectories(source))
            CopyDirectory(d, Path.Combine(target, Path.GetFileName(d)));
    }

    private async Task DownloadAsync(HttpResponseMessage resp, string path, CancellationToken ct,
        bool append = false, long offset = 0, long? total = null)
    {
        total ??= resp.Content.Headers.ContentLength + (append ? offset : 0);
        await using var src = await resp.Content.ReadAsStreamAsync(ct);
        await using var dst = append ? new FileStream(path, FileMode.Append, FileAccess.Write) : File.Create(path);
        var buf = new byte[1 << 16];
        long done = append ? offset : 0, lastLog = done;
        int n;
        while ((n = await src.ReadAsync(buf, ct)) > 0)
        {
            await dst.WriteAsync(buf.AsMemory(0, n), ct);
            done += n;
            if (done - lastLog > 10 * 1024 * 1024)
            {
                lastLog = done;
                _log(total.HasValue
                    ? $"  Downloaden… {done / 1048576.0:N0} / {total.Value / 1048576.0:N0} MB"
                    : $"  Downloaden… {done / 1048576.0:N0} MB");
            }
        }
    }

    private static IEnumerable<string> ReadLines(TextReader reader)
    {
        string? line;
        while ((line = reader.ReadLine()) != null) yield return line;
    }
}
