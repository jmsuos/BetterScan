using Microsoft.Win32;

namespace BetterScan.Core;

public static class RegistryUtil
{
    public static RegistryKey OpenBase(string hive) => hive switch
    {
        "HKLM" => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64),
        "HKCU" => RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64),
        "HKU" => RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64),
        _ => throw new ArgumentException("Onbekende hive: " + hive),
    };

    public static RegistryKey? Open(string hive, string path, bool writable = false)
    {
        try
        {
            using var b = OpenBase(hive);
            return b.OpenSubKey(path, writable);
        }
        catch
        {
            return null;
        }
    }

    public static string FullName(string hive, string key) =>
        (hive == "HKLM" ? "HKEY_LOCAL_MACHINE" : hive == "HKCU" ? "HKEY_CURRENT_USER" : "HKEY_USERS") + "\\" + key;

    public static string Display(string hive, string key, string? value = null) =>
        value == null ? $"{hive}\\{key}" : $"{hive}\\{key}  [{(value.Length == 0 ? "(Standaard)" : value)}]";

    /// <summary>Serialiseert een registerwaarde zodat hij later hersteld kan worden.</summary>
    public static (string Kind, string Data)? Backup(RegistryKey key, string valueName)
    {
        var raw = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (raw == null) return null;
        var kind = key.GetValueKind(valueName);
        var data = raw switch
        {
            string s => s,
            string[] arr => string.Join("\0", arr),
            byte[] b => Convert.ToBase64String(b),
            int i => i.ToString(),
            long l => l.ToString(),
            _ => raw.ToString() ?? "",
        };
        return (kind.ToString(), data);
    }

    public static void Restore(RegistryKey key, string valueName, string kindName, string data)
    {
        var kind = Enum.Parse<RegistryValueKind>(kindName);
        object value = kind switch
        {
            RegistryValueKind.MultiString => data.Split('\0'),
            RegistryValueKind.Binary => Convert.FromBase64String(data),
            RegistryValueKind.DWord => int.Parse(data),
            RegistryValueKind.QWord => long.Parse(data),
            _ => data,
        };
        key.SetValue(valueName, value, kind);
    }
}
