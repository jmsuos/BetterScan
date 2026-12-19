using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace BetterScan.Core;

/// <summary>Verzamelt de uitvoerbare bestanden van alle draaiende processen.</summary>
public static class ProcessScanner
{
    public static List<(int Pid, string Name, string? Path)> GetProcesses()
    {
        var list = new List<(int, string, string?)>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                string? path = null;
                try
                {
                    path = GetImagePath(p.Id);
                }
                catch
                {
                }
                list.Add((p.Id, p.ProcessName, path));
            }
        }
        return list;
    }

    public static string? GetImagePath(int pid)
    {
        var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally
        {
            CloseHandle(h);
        }
    }

    public static void Kill(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill(entireProcessTree: true);
            p.WaitForExit(5000);
        }
        catch (ArgumentException)
        {
            // al gestopt
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, int flags, StringBuilder exeName, ref int size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);
}
