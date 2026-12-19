using System.IO.Enumeration;

namespace BetterScan.Core;

/// <summary>Bepaalt welke bestanden gescand worden voor snelle, volledige of aangepaste scans.</summary>
public static class FileCollector
{
    // OneDrive/cloud-bestanden die nog niet lokaal staan niet aanraken (zou een download starten)
    private const FileAttributes RecallOnOpen = (FileAttributes)0x00040000;
    private const FileAttributes RecallOnDataAccess = (FileAttributes)0x00400000;
    private const FileAttributes SkipFileAttributes = FileAttributes.Offline | RecallOnOpen | RecallOnDataAccess;

    private static readonly HashSet<string> CacheDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Cache", "Code Cache", "GPUCache", "ShaderCache", "GrShaderCache", "DawnCache", "CacheStorage", "INetCache",
    };

    private static readonly HashSet<string> DevDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", ".git", ".nuget", ".gradle", ".m2", "__pycache__", ".venv",
    };

    public static List<(string Path, int Depth)> QuickRoots()
    {
        string F(Environment.SpecialFolder f) => Environment.GetFolderPath(f);
        var profile = F(Environment.SpecialFolder.UserProfile);
        var windows = F(Environment.SpecialFolder.Windows);
        var usersRoot = Path.GetDirectoryName(profile) ?? @"C:\Users";
        return new List<(string, int)>
        {
            (Path.GetTempPath(), -1),
            (Path.Combine(windows, "Temp"), -1),
            (F(Environment.SpecialFolder.ApplicationData), -1),
            (F(Environment.SpecialFolder.LocalApplicationData), -1),
            (Path.Combine(profile, "Downloads"), -1),
            (F(Environment.SpecialFolder.DesktopDirectory), -1),
            (F(Environment.SpecialFolder.Startup), -1),
            (F(Environment.SpecialFolder.CommonStartup), -1),
            (F(Environment.SpecialFolder.CommonApplicationData), 2),
            (Path.Combine(usersRoot, "Public"), -1),
            (profile, 0),
        };
    }

    public static List<(string Path, int Depth)> FullRoots() =>
        DriveInfo.GetDrives()
            .Where(d => d.DriveType == DriveType.Fixed && d.IsReady)
            .Select(d => (d.RootDirectory.FullName, -1))
            .ToList();

    public static List<string> Collect(
        ScanRequest req,
        AppSettings s,
        IEnumerable<string> priorityFiles,
        ExclusionMatcher exclusions,
        ProgressReporter reporter,
        CancellationToken ct)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        void Add(string p)
        {
            if (seen.Add(p)) list.Add(p);
        }

        foreach (var p in priorityFiles)
        {
            if (File.Exists(p) && !exclusions.IsPathExcluded(p)) Add(p);
        }

        var roots = req.Type switch
        {
            ScanType.Quick => QuickRoots(),
            ScanType.Full => FullRoots(),
            _ => req.Paths.Select(p => (p, -1)).ToList(),
        };

        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var skipFull = new[]
        {
            Path.Combine(windir, "WinSxS"),
            Path.Combine(windir, "servicing"),
            Path.Combine(windir, "SoftwareDistribution"),
            Path.Combine(windir, "Installer"),
        };

        foreach (var (root, depth) in roots)
        {
            ct.ThrowIfCancellationRequested();
            if (File.Exists(root))
            {
                // Expliciet gekozen bestand altijd scannen, ongeacht type
                if (!exclusions.IsPathExcluded(root)) Add(Path.GetFullPath(root));
                continue;
            }
            if (!Directory.Exists(root) || exclusions.IsPathExcluded(root)) continue;

            var options = new EnumerationOptions
            {
                RecurseSubdirectories = depth != 0,
                MaxRecursionDepth = depth < 0 ? int.MaxValue : depth,
                IgnoreInaccessible = true,
                AttributesToSkip = 0,
                ReturnSpecialDirectories = false,
            };
            var maxBytes = (long)s.MaxFileSizeMb * 1024 * 1024;
            var scanAll = s.ScanAllFileTypes;
            var skipDev = s.SkipDevFolders;
            var isFull = req.Type == ScanType.Full;

            var enumerable = new FileSystemEnumerable<string>(root, (ref FileSystemEntry e) => e.ToFullPath(), options)
            {
                ShouldRecursePredicate = (ref FileSystemEntry e) =>
                {
                    if ((e.Attributes & FileAttributes.ReparsePoint) != 0) return false;
                    var name = e.FileName;
                    if (name.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase)) return false;
                    if (CacheDirNames.Contains(name.ToString())) return false;
                    if (skipDev && DevDirNames.Contains(name.ToString())) return false;
                    var full = e.ToFullPath();
                    if (isFull && skipFull.Any(x => full.Equals(x, StringComparison.OrdinalIgnoreCase))) return false;
                    return !exclusions.IsPathExcluded(full);
                },
                ShouldIncludePredicate = (ref FileSystemEntry e) =>
                {
                    if (e.IsDirectory) return false;
                    if ((e.Attributes & SkipFileAttributes) != 0) return false;
                    if (e.Length == 0 || e.Length > maxBytes) return false;
                    return FileTypes.IsCandidate(e.ToFullPath(), e.FileName, scanAll);
                },
            };

            try
            {
                foreach (var file in enumerable)
                {
                    ct.ThrowIfCancellationRequested();
                    if (exclusions.IsPathExcluded(file)) continue;
                    Add(file);
                    reporter.Tick(file);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                // Map verdween of is niet toegankelijk
            }
        }
        return list;
    }
}
