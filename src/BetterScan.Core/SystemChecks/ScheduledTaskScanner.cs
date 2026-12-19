using System.Xml.Linq;

namespace BetterScan.Core;

/// <summary>Leest alle geplande taken uit C:\Windows\System32\Tasks (vereist adminrechten).</summary>
public sealed class ScheduledTaskScanner : ISystemScanner
{
    public string Name => "Geplande taken";

    public static string TasksRoot => Path.Combine(Environment.SystemDirectory, "Tasks");

    public void Scan(SystemScanContext ctx, CancellationToken ct)
    {
        if (!Directory.Exists(TasksRoot)) return;
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
        foreach (var file in Directory.EnumerateFiles(TasksRoot, "*", opts))
        {
            ct.ThrowIfCancellationRequested();
            XDocument doc;
            try
            {
                doc = XDocument.Load(file);
            }
            catch
            {
                continue;
            }
            var taskName = file[TasksRoot.Length..]; // begint met "\"
            foreach (var exec in doc.Descendants().Where(e => e.Name.LocalName == "Exec"))
            {
                var command = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value?.Trim();
                var args = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Arguments")?.Value?.Trim() ?? "";
                if (string.IsNullOrEmpty(command)) continue;

                var exe = PathUtil.ExtractExecutable(command.StartsWith('"') ? command : $"\"{command.Trim('"')}\"");
                ctx.AddFile(exe);
                var full = $"{command} {args}".Trim();
                var eval = ctx.Evaluate(full, exe);
                if (eval == null) continue;
                ctx.Add(new Detection
                {
                    Kind = DetectionKind.ScheduledTask,
                    Category = ThreatCategory.Suspicious,
                    Severity = eval.Value.Severity,
                    Name = eval.Value.Name,
                    Engine = "Heuristiek",
                    Location = taskName,
                    FilePath = exe,
                    Details = eval.Value.Reason + "  →  " + full,
                });
                break;
            }
        }
    }
}
