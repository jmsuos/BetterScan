using System.Buffers.Binary;

namespace BetterScan.Core;

/// <summary>
/// SHA256-database van bekende malware (MalwareBazaar). Opgeslagen als gesorteerde
/// binaire lijst (32 bytes per hash) zodat ~1 miljoen hashes in ~32 MB passen en
/// opzoeken via binary search gaat.
/// </summary>
public sealed class HashDatabase
{
    public const string KnownHashName = "Malware.KnownHash.MalwareBazaar";

    private readonly (UInt128 Hi, UInt128 Lo)[] _hashes;
    private readonly Dictionary<string, string> _custom;

    private static HashDatabase? _shared;
    private static DateTime _sharedStamp;
    private static readonly object Gate = new();

    // Ingebouwde test-hash: EICAR-testbestand (onschadelijk, wordt door elke scanner herkend)
    private static readonly Dictionary<string, string> BuiltIn = new()
    {
        ["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"] = "EICAR-Test-File",
    };

    private HashDatabase((UInt128, UInt128)[] hashes, Dictionary<string, string> custom)
    {
        _hashes = hashes;
        _custom = custom;
    }

    public int Count => _hashes.Length + _custom.Count;

    public string? Lookup(string sha256Hex)
    {
        if (_custom.TryGetValue(sha256Hex, out var name)) return name;
        if (_hashes.Length == 0 || sha256Hex.Length != 64) return null;
        var key = Parse(sha256Hex);
        return Array.BinarySearch(_hashes, key) >= 0 ? KnownHashName : null;
    }

    public static HashDatabase LoadShared()
    {
        lock (Gate)
        {
            var stamp = File.Exists(AppPaths.HashDb) ? File.GetLastWriteTimeUtc(AppPaths.HashDb) : DateTime.MinValue;
            var customStamp = File.Exists(AppPaths.CustomHashes) ? File.GetLastWriteTimeUtc(AppPaths.CustomHashes) : DateTime.MinValue;
            var combined = stamp > customStamp ? stamp : customStamp;
            if (_shared == null || combined != _sharedStamp)
            {
                _shared = Load();
                _sharedStamp = combined;
            }
            return _shared;
        }
    }

    private static HashDatabase Load()
    {
        var hashes = Array.Empty<(UInt128, UInt128)>();
        if (File.Exists(AppPaths.HashDb))
        {
            var bytes = File.ReadAllBytes(AppPaths.HashDb);
            var n = bytes.Length / 32;
            hashes = new (UInt128, UInt128)[n];
            for (var i = 0; i < n; i++)
            {
                var span = bytes.AsSpan(i * 32, 32);
                hashes[i] = (BinaryPrimitives.ReadUInt128BigEndian(span[..16]), BinaryPrimitives.ReadUInt128BigEndian(span[16..]));
            }
        }

        var custom = new Dictionary<string, string>(BuiltIn, StringComparer.OrdinalIgnoreCase);
        if (File.Exists(AppPaths.CustomHashes))
        {
            foreach (var line in File.ReadLines(AppPaths.CustomHashes))
            {
                var t = line.Trim();
                if (t.Length < 64 || t.StartsWith('#')) continue;
                var parts = t.Split(new[] { ',', ';', '\t', ' ' }, 2, StringSplitOptions.RemoveEmptyEntries);
                if (parts[0].Length != 64) continue;
                custom[parts[0].ToLowerInvariant()] = parts.Length > 1 ? parts[1].Trim() : "Malware.CustomHash";
            }
        }
        else
        {
            File.WriteAllText(AppPaths.CustomHashes,
                "# Eigen hashes, één per regel:  sha256[,naam]\r\n# Voorbeeld:\r\n# 0123...abcd,Trojan.MijnVondst\r\n");
        }
        return new HashDatabase(hashes, custom);
    }

    /// <summary>Bouwt hashes.bin uit een lijst hex-hashes. Retourneert het aantal unieke hashes.</summary>
    public static int Build(IEnumerable<string> hexHashes, string outPath, bool mergeExisting = false)
    {
        var list = new List<(UInt128, UInt128)>(1_000_000);
        if (mergeExisting && File.Exists(outPath))
        {
            var bytes = File.ReadAllBytes(outPath);
            for (var i = 0; i + 32 <= bytes.Length; i += 32)
            {
                var span = bytes.AsSpan(i, 32);
                list.Add((BinaryPrimitives.ReadUInt128BigEndian(span[..16]), BinaryPrimitives.ReadUInt128BigEndian(span[16..])));
            }
        }
        foreach (var h in hexHashes)
        {
            var t = h.Trim();
            if (t.Length != 64 || !IsHex(t)) continue;
            list.Add(Parse(t));
        }
        list.Sort();
        var tmp = outPath + ".tmp";
        var count = 0;
        using (var fs = File.Create(tmp))
        {
            Span<byte> buf = stackalloc byte[32];
            (UInt128, UInt128)? prev = null;
            foreach (var item in list)
            {
                if (prev == item) continue;
                prev = item;
                BinaryPrimitives.WriteUInt128BigEndian(buf[..16], item.Item1);
                BinaryPrimitives.WriteUInt128BigEndian(buf[16..], item.Item2);
                fs.Write(buf);
                count++;
            }
        }
        File.Move(tmp, outPath, overwrite: true);
        return count;
    }

    // ---- Binaire hulpfuncties (gebruikt door de mirror) ----

    public static (UInt128, UInt128)[] ReadBinary(string path)
    {
        if (!File.Exists(path)) return Array.Empty<(UInt128, UInt128)>();
        var bytes = File.ReadAllBytes(path);
        var result = new (UInt128, UInt128)[bytes.Length / 32];
        for (var i = 0; i < result.Length; i++)
        {
            var span = bytes.AsSpan(i * 32, 32);
            result[i] = (BinaryPrimitives.ReadUInt128BigEndian(span[..16]), BinaryPrimitives.ReadUInt128BigEndian(span[16..]));
        }
        return result;
    }

    public static IEnumerable<(UInt128, UInt128)> ParseHex(IEnumerable<string> hexHashes)
    {
        foreach (var h in hexHashes)
        {
            var t = h.Trim();
            if (t.Length == 64 && IsHex(t)) yield return Parse(t);
        }
    }

    /// <summary>Sorteert, ontdubbelt en schrijft hashes als binaire lijst. Retourneert het aantal.</summary>
    public static int WriteBinary(IEnumerable<(UInt128, UInt128)> items, string outPath)
    {
        var list = items.ToList();
        list.Sort();
        var tmp = outPath + ".tmp";
        var count = 0;
        using (var fs = File.Create(tmp))
        {
            Span<byte> buf = stackalloc byte[32];
            (UInt128, UInt128)? prev = null;
            foreach (var item in list)
            {
                if (prev == item) continue;
                prev = item;
                BinaryPrimitives.WriteUInt128BigEndian(buf[..16], item.Item1);
                BinaryPrimitives.WriteUInt128BigEndian(buf[16..], item.Item2);
                fs.Write(buf);
                count++;
            }
        }
        File.Move(tmp, outPath, overwrite: true);
        return count;
    }

    private static (UInt128, UInt128) Parse(string hex)
    {
        ReadOnlySpan<byte> b = Convert.FromHexString(hex);
        return (BinaryPrimitives.ReadUInt128BigEndian(b[..16]), BinaryPrimitives.ReadUInt128BigEndian(b[16..]));
    }

    private static bool IsHex(string s)
    {
        foreach (var c in s)
        {
            if (!Uri.IsHexDigit(c)) return false;
        }
        return true;
    }
}
