namespace BetterScan.Core;

/// <summary>
/// Alle data van BetterScan staat in %LOCALAPPDATA%\BetterScan. Er wordt niets
/// geïnstalleerd als service of autostart: de app draait alleen als je hem opent.
/// </summary>
public static class AppPaths
{
    // BETTERSCAN_HOME: andere datamap (voor tests en de mirror-workflow)
    public static string Root { get; } = Environment.GetEnvironmentVariable("BETTERSCAN_HOME") is { Length: > 0 } home
        ? Path.GetFullPath(home)
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BetterScan");

    public static string SettingsFile => Path.Combine(Dir(""), "settings.json");
    public static string Quarantine => Dir("quarantine");
    public static string Reports => Dir("reports");
    public static string Db => Dir("db");
    public static string Tools => Dir("tools");
    public static string Temp => Dir("temp");

    public static string HashDb => Path.Combine(Db, "hashes.bin");
    public static string CustomHashes => Path.Combine(Db, "custom_hashes.txt");
    public static string PupNamesFile => Path.Combine(Db, "pup_names.txt");
    public static string ExtensionBlocklistFile => Path.Combine(Db, "bad_extensions.txt");

    public static string YaraDir => Dir(Path.Combine("db", "yara"));
    public static string YaraRulesDir => Dir(Path.Combine("db", "yara", "signature-base"));
    public static string YaraCustomDir => Dir(Path.Combine("db", "yara", "custom"));
    public static string YaraCompiled => Path.Combine(YaraDir, "rules.yarc");
    public static string ClamDbDir => Dir(Path.Combine("db", "clamav"));

    public static string YaraToolDir => Dir(Path.Combine("tools", "yara"));
    public static string ClamToolDir => Dir(Path.Combine("tools", "clamav"));
    public static string YaraExe => Path.Combine(YaraToolDir, "yara64.exe");
    public static string YaracExe => Path.Combine(YaraToolDir, "yarac64.exe");
    public static string ClamScanExe => Path.Combine(ClamToolDir, "clamscan.exe");
    public static string FreshClamExe => Path.Combine(ClamToolDir, "freshclam.exe");

    private static string Dir(string relative)
    {
        var path = relative.Length == 0 ? Root : Path.Combine(Root, relative);
        Directory.CreateDirectory(path);
        return path;
    }
}
