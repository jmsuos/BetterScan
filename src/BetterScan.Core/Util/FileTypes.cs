using System.Security.Cryptography;

namespace BetterScan.Core;

public static class FileTypes
{
    /// <summary>Bestandstypen die code kunnen bevatten of uitvoeren (zelfde aanpak als Malwarebytes).</summary>
    public static readonly HashSet<string> RiskyExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv", ".efi",
        ".msi", ".msp", ".msix", ".appx", ".appxbundle", ".msixbundle",
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
        ".hta", ".lnk", ".url", ".jar", ".chm", ".reg", ".inf", ".xll", ".wll", ".application",
        ".appref-ms", ".gadget", ".msc", ".scf",
        ".doc", ".docm", ".dotm", ".xls", ".xlsm", ".xltm", ".xlam", ".ppt", ".pptm", ".ppam",
        ".rtf", ".pdf", ".one",
        ".iso", ".img", ".vhd", ".vhdx",
        ".zip", ".rar", ".7z", ".cab", ".gz", ".tar", ".tgz",
        ".tmp", ".dat", ".bin",
    };

    /// <summary>Uitvoerbare extensies (voor de dubbele-extensie heuristiek).</summary>
    public static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".ps1", ".msi", ".cpl",
    };

    public static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1",
    };

    public static readonly HashSet<string> DocumentExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif",
        ".mp3", ".mp4", ".avi", ".zip", ".rar", ".rtf", ".csv",
    };

    /// <summary>Is dit bestand interessant om te scannen? Bestanden zonder extensie worden op een MZ-header gecontroleerd.</summary>
    public static bool IsCandidate(string fullPath, ReadOnlySpan<char> fileName, bool scanAll)
    {
        if (scanAll) return true;
        var ext = Path.GetExtension(fileName);
        if (ext.Length == 0) return HasPeHeader(fullPath);
        return RiskyExtensions.Contains(ext.ToString());
    }

    public static bool HasPeHeader(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 16);
            Span<byte> buf = stackalloc byte[2];
            return fs.Read(buf) == 2 && buf[0] == (byte)'M' && buf[1] == (byte)'Z';
        }
        catch
        {
            return false;
        }
    }

    public static string Sha256(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }
}
