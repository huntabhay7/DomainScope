using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace DomainScope.Core;

public static class SmbProbe
{
    private const int Port = 445;
    private const int MaxConcurrency = 32;
    private const int ExitIoError = 3;

    public static async Task<int> ExecuteAsync(string manifestPath, string outputPath,
        int timeoutMs, int maxHosts, TextWriter stdout, TextWriter stderr)
    {
        if (timeoutMs is < 100 or > 5000 || maxHosts is < 1 or > 4096)
        {
            stderr.WriteLine("smb-probe requires --timeout-ms in 100..5000 and --max-hosts in 1..4096.");
            return AssessmentController.ExitUsage;
        }

        var runId = Guid.NewGuid().ToString("N");
        var counts = new Dictionary<string, int>
        {
            ["rowsRead"] = 0,
            ["invalidRows"] = 0,
            ["outOfScopeRows"] = 0,
            ["duplicateRows"] = 0,
            ["eligibleTargets"] = 0,
            ["open"] = 0,
            ["closed"] = 0,
            ["timeout"] = 0
        };
        var operatorName = "unknown";
        string? outputDirectory = null;

        void Audit(string @event, string status, IReadOnlyList<string> reasons) =>
            AuditLog.Append(outputDirectory!, runId, operatorName, @event, status, reasons, counts);

        int Reject(params IReadOnlyList<string> reasons)
        {
            Audit("smb_probe_rejected", "rejected", reasons);
            foreach (var reason in reasons) stderr.WriteLine(reason);
            stderr.WriteLine("SMB probe stopped before any connections were attempted.");
            return AssessmentController.ExitInvalidScope;
        }

        try
        {
            outputPath = Path.GetFullPath(outputPath);
            var directory = Path.GetDirectoryName(outputPath);
            if (directory is null || !LocalFilePath.IsLocal(outputPath) ||
                Path.GetFileName(outputPath).Equals("audit.jsonl", StringComparison.OrdinalIgnoreCase) ||
                !LocalFilePath.IsLocal(Path.Combine(directory, "audit.jsonl")))
            {
                stderr.WriteLine("SMB probe requires local report and audit paths without links.");
                return ExitIoError;
            }
            outputDirectory = directory;

            manifestPath = Path.GetFullPath(manifestPath);
            if (!LocalFilePath.IsLocal(manifestPath))
                return Reject("SMB probe requires a local manifest path without links.");

            var parsed = ManifestReader.Load(manifestPath);
            if (!parsed.IsValid) return Reject(parsed.Errors);

            var validated = ScopeValidator.Validate(parsed.Manifest!, Path.GetDirectoryName(manifestPath)!,
                requireLocalInputs: true);
            if (!validated.IsValid) return Reject(validated.Errors);

            var scope = validated.Scope!;
            operatorName = scope.Operator;
            if (!scope.InputFiles.TryGetValue("assets", out var inventoryPath) ||
                !Path.GetExtension(inventoryPath).Equals(".csv", StringComparison.OrdinalIgnoreCase))
            {
                return Reject("SMB probe requires an assets CSV declared in inputFiles.");
            }

            var targets = new List<SmbTarget>();
            var rejection = SmbTargetSelector.SelectTargets(inventoryPath, scope, maxHosts, counts, targets);
            if (rejection is not null) return Reject(rejection);

            Audit("smb_probe_started", "accepted", []);
            var observations = new Observation[targets.Count];
            using (var writer = new StreamWriter(new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write)))
            {
                writer.NewLine = "\r\n";
                await Parallel.ForAsync(0, targets.Count, new ParallelOptions
                {
                    MaxDegreeOfParallelism = MaxConcurrency
                }, async (i, _) => observations[i] = await ConnectAsync(targets[i].Address, timeoutMs));

                writer.WriteLine("hostname,ip,port,status,observedUtc");
                for (var i = 0; i < targets.Count; i++)
                {
                    var (hostname, address) = targets[i];
                    var (status, observedUtc) = observations[i];
                    counts[status]++;
                    CsvField.Write(writer, hostname);
                    writer.Write(',');
                    CsvField.Write(writer, address.ToString());
                    writer.Write($",{Port},{status},");
                    writer.WriteLine(observedUtc.ToString("O", CultureInfo.InvariantCulture));
                }
            }
            Audit("smb_probe_completed", "completed", []);
            stdout.WriteLine($"SMB probe: {targets.Count} unique targets, {counts["open"]} open, " +
                $"{counts["closed"]} closed, {counts["timeout"]} timeout.");
            return AssessmentController.ExitOk;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            const string reason = "SMB probe could not access a local file or write the report or audit.";
            if (outputDirectory is not null)
            {
                try { Audit("smb_probe_failed", "failed", [reason]); }
                catch (Exception auditError) when (auditError is IOException or UnauthorizedAccessException or ArgumentException)
                {
                    // The audit may itself be unavailable. Do not expose file or row contents.
                }
            }
            stderr.WriteLine(reason);
            return ExitIoError;
        }
    }

    private static async ValueTask<Observation> ConnectAsync(IPAddress address, int timeoutMs)
    {
        string status;
        try
        {
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            using var deadline = new CancellationTokenSource(timeoutMs);
            await socket.ConnectAsync(new IPEndPoint(address, Port), deadline.Token);
            status = "open";
        }
        catch (SocketException)
        {
            status = "closed";
        }
        catch (OperationCanceledException)
        {
            status = "timeout";
        }
        return new Observation(status, DateTime.UtcNow);
    }

    private readonly record struct Observation(string Status, DateTime ObservedUtc);
}
