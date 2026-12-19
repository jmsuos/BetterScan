using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text.Json.Serialization;

namespace BetterScan.Core;

public sealed class QuarantineItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DateTime Date { get; set; } = DateTime.Now;
    public DetectionKind Kind { get; set; }
    public ThreatCategory Category { get; set; }
    public string ThreatName { get; set; } = "";
    public string Location { get; set; } = "";
    public string? FilePath { get; set; }
    public string? Sha256 { get; set; }
    public long Size { get; set; }
    public string? Payload { get; set; }
    public string? RegHive { get; set; }
    public string? RegKey { get; set; }
    public string? RegValueName { get; set; }
    public string? RegValueKind { get; set; }
    public string? RegValueData { get; set; }
    public string? Extra { get; set; }
    public bool PendingReboot { get; set; }

    [JsonIgnore]
    public string KindLabel => new Detection { Kind = Kind }.KindLabel;

    [JsonIgnore]
    public string SizeLabel => Size <= 0 ? "" : Size < 1024 * 1024 ? $"{Size / 1024.0:N0} KB" : $"{Size / 1048576.0:N1} MB";
}

/// <summary>
/// Quarantaine: elk item krijgt een eigen map met meta.json en de (versleutelde) inhoud.
/// Bestanden worden met XOR versleuteld zodat ze niet per ongeluk uitgevoerd of door
/// andere scanners opnieuw gemeld worden.
/// </summary>
public static class QuarantineStore
{
    private const byte Key = 0xA5;

    public static string ItemDir(string id) => Path.Combine(AppPaths.Quarantine, id);

    public static List<QuarantineItem> List()
    {
        var list = new List<QuarantineItem>();
        foreach (var dir in Directory.EnumerateDirectories(AppPaths.Quarantine))
        {
            try
            {
                var item = Json.Load<QuarantineItem>(Path.Combine(dir, "meta.json"));
                if (item != null) list.Add(item);
            }
            catch
            {
            }
        }
        return list.OrderByDescending(i => i.Date).ToList();
    }

    public static void Save(QuarantineItem item)
    {
        Directory.CreateDirectory(ItemDir(item.Id));
        Json.Save(Path.Combine(ItemDir(item.Id), "meta.json"), item);
    }

    public static void Delete(QuarantineItem item)
    {
        var dir = ItemDir(item.Id);
        if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
    }

    /// <summary>Versleutelt een bestand naar de quarantaine en verwijdert het origineel.</summary>
    public static void QuarantineFile(QuarantineItem item, string path)
    {
        var dir = ItemDir(item.Id);
        Directory.CreateDirectory(dir);
        item.Payload = "data.bin";
        item.FilePath = path;
        var fi = new FileInfo(path);
        item.Size = fi.Length;
        item.Sha256 ??= TryHash(path);

        using (var src = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var dst = File.Create(Path.Combine(dir, item.Payload)))
        {
            XorCopy(src, dst);
        }

        try
        {
            if (fi.IsReadOnly) fi.IsReadOnly = false;
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Bestand in gebruik: verwijderen bij de volgende herstart
            if (!MoveFileEx(path, null, 0x4 /* MOVEFILE_DELAY_UNTIL_REBOOT */))
                throw new IOException("Bestand is in gebruik en kan niet worden verwijderd.", ex);
            item.PendingReboot = true;
        }
        Save(item);
    }

    public static void RestoreFile(QuarantineItem item, bool overwrite)
    {
        if (item.Payload == null || item.FilePath == null) throw new InvalidOperationException("Geen bestand opgeslagen.");
        if (File.Exists(item.FilePath) && !overwrite)
            throw new IOException("Er staat al een bestand op de oorspronkelijke locatie.");
        Directory.CreateDirectory(Path.GetDirectoryName(item.FilePath)!);
        using var src = File.OpenRead(Path.Combine(ItemDir(item.Id), item.Payload));
        using var dst = File.Create(item.FilePath);
        XorCopy(src, dst);
    }

    public static void ZipDirectory(QuarantineItem item, string directory)
    {
        var dir = ItemDir(item.Id);
        Directory.CreateDirectory(dir);
        item.Payload = "folder.zip";
        item.FilePath = directory;
        var zip = Path.Combine(dir, item.Payload);
        ZipFile.CreateFromDirectory(directory, zip, CompressionLevel.Fastest, includeBaseDirectory: false);
        item.Size = new FileInfo(zip).Length;
        Directory.Delete(directory, recursive: true);
        Save(item);
    }

    public static void UnzipDirectory(QuarantineItem item)
    {
        if (item.Payload == null || item.FilePath == null) throw new InvalidOperationException("Geen map opgeslagen.");
        ZipFile.ExtractToDirectory(Path.Combine(ItemDir(item.Id), item.Payload), item.FilePath, overwriteFiles: true);
    }

    private static void XorCopy(Stream src, Stream dst)
    {
        var buf = new byte[1 << 20];
        int n;
        while ((n = src.Read(buf, 0, buf.Length)) > 0)
        {
            for (var i = 0; i < n; i++) buf[i] ^= Key;
            dst.Write(buf, 0, n);
        }
    }

    private static string? TryHash(string path)
    {
        try { return FileTypes.Sha256(path); } catch { return null; }
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool MoveFileEx(string existing, string? newName, int flags);
}
