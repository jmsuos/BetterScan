namespace BetterScan.Core;

public sealed class ExclusionMatcher
{
    private readonly List<string> _paths;
    private readonly HashSet<string> _hashes;
    private readonly HashSet<string> _names;

    public ExclusionMatcher(AppSettings s)
    {
        _paths = s.ExcludedPaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => Environment.ExpandEnvironmentVariables(p.Trim()).TrimEnd('\\'))
            .ToList();
        // Nooit onze eigen quarantaine, database en tools scannen
        _paths.Add(AppPaths.Root);
        _hashes = new HashSet<string>(s.ExcludedHashes.Select(h => h.Trim().ToLowerInvariant()));
        _names = new HashSet<string>(s.ExcludedDetectionNames, StringComparer.OrdinalIgnoreCase);
    }

    public bool HasHashExclusions => _hashes.Count > 0;

    public bool IsPathExcluded(string path)
    {
        foreach (var p in _paths)
        {
            if (PathUtil.IsUnder(path, p)) return true;
        }
        return false;
    }

    public bool IsHashExcluded(string? sha) => sha != null && _hashes.Contains(sha);

    public bool IsExcluded(Detection d)
    {
        if (_names.Contains(d.Name)) return true;
        if (IsHashExcluded(d.Sha256)) return true;
        if (d.Kind is DetectionKind.File or DetectionKind.BrowserExtension && IsPathExcluded(d.Location)) return true;
        if (d.Kind != DetectionKind.File && _names.Contains(d.Name + "|" + d.Location)) return true;
        return false;
    }

    /// <summary>Uitsluitingssleutel voor niet-bestand detecties: naam + locatie.</summary>
    public static string KeyFor(Detection d) => d.Name + "|" + d.Location;
}
