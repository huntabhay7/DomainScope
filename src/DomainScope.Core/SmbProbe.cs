using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Microsoft.VisualBasic.FileIO;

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

            var targets = new List<Target>();
            var rejection = SelectTargets(inventoryPath, scope, maxHosts, counts, targets);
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
                    WriteCsvField(writer, hostname);
                    writer.Write(',');
                    WriteCsvField(writer, address.ToString());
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

    private static string? SelectTargets(string inventoryPath, NormalizedScope scope, int maxHosts,
        Dictionary<string, int> counts, List<Target> targets)
    {
        var networks = scope.CidrRanges.Select(IPNetwork.Parse).ToArray();
        var seen = new HashSet<IPAddress>();
        using var csv = new TextFieldParser(inventoryPath) { TrimWhiteSpace = false };
        csv.SetDelimiters(",");
        try
        {
            var header = csv.ReadFields();
            if (header is null || !TryFindColumn(header, "hostname", out var hostnameColumn) ||
                !TryFindColumn(header, "ip", out var ipColumn))
            {
                return "Assets CSV must have unique hostname and ip columns.";
            }

            while (csv.ReadFields() is { } row)
            {
                counts["rowsRead"]++;
                if (row.Length != header.Length ||
                    !ScopeValidator.TryNormalizeDomain(row[hostnameColumn], out var hostname) ||
                    !TryParseAddress(row[ipColumn], out var address))
                {
                    counts["invalidRows"]++;
                    continue;
                }
                if (!IsApprovedHost(hostname, scope.ApprovedDomains) || !IsApprovedAddress(address, networks))
                {
                    counts["outOfScopeRows"]++;
                    continue;
                }
                if (!seen.Add(address))
                {
                    counts["duplicateRows"]++;
                    continue;
                }
                counts["eligibleTargets"] = seen.Count;
                if (seen.Count > maxHosts)
                {
                    return "Eligible SMB probe targets exceed --max-hosts.";
                }
                targets.Add(new Target(hostname, address));
            }
        }
        catch (MalformedLineException)
        {
            return "Assets CSV contains malformed CSV syntax.";
        }
        return null;
    }

    private static bool TryFindColumn(string[] header, string name, out int column)
    {
        column = -1;
        for (var i = 0; i < header.Length; i++)
        {
            if (!header[i].AsSpan().Trim().Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
            if (column >= 0) return false;
            column = i;
        }
        return column >= 0;
    }

    private static bool TryParseAddress(string value, out IPAddress address)
    {
        var text = value.AsSpan().Trim();
        address = IPAddress.None;
        if (text.Contains('%') || !IPAddress.TryParse(text, out var parsed)) return false;
        if (parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<char> canonical = stackalloc char[15];
            return !parsed.Equals(IPAddress.Any) && !parsed.Equals(IPAddress.Broadcast) &&
                parsed.TryFormat(canonical, out var length) && text.SequenceEqual(canonical[..length]) &&
                AcceptAddress(parsed, out address);
        }
        if (parsed.IsIPv4MappedToIPv6) parsed = parsed.MapToIPv4();
        return !parsed.Equals(IPAddress.Any) && !parsed.Equals(IPAddress.IPv6Any) &&
            !parsed.Equals(IPAddress.Broadcast) && AcceptAddress(parsed, out address);
    }

    private static bool AcceptAddress(IPAddress parsed, out IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        parsed.TryWriteBytes(bytes, out var length);
        address = parsed;
        return length == 4 ? bytes[0] is < 224 or > 239 : bytes[0] != 0xff;
    }

    private static bool IsApprovedHost(string hostname, IReadOnlyList<string> domains)
    {
        foreach (var domain in domains)
        {
            if (hostname.EndsWith(domain, StringComparison.Ordinal) &&
                (hostname.Length == domain.Length || hostname[^(domain.Length + 1)] == '.'))
                return true;
        }
        return false;
    }

    private static bool IsApprovedAddress(IPAddress address, IPNetwork[] networks)
    {
        foreach (var network in networks)
        {
            if (address.AddressFamily == network.BaseAddress.AddressFamily && network.Contains(address))
                return true;
        }
        return false;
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

    private static void WriteCsvField(TextWriter writer, string field)
    {
        var trimmed = field.AsSpan().TrimStart();
        var guard = (field.Length > 0 && field[0] is '\t' or '\r' or '\n') ||
            (trimmed.Length > 0 && trimmed[0] is '=' or '+' or '-' or '@');
        var quote = field.AsSpan().IndexOfAny(",'\"\r\n".AsSpan()) >= 0;
        if (quote || guard) writer.Write('"');
        if (guard) writer.Write('\'');
        if (quote || guard)
        {
            foreach (var c in field)
            {
                if (c == '"') writer.Write('"');
                writer.Write(c);
            }
            writer.Write('"');
        }
        else writer.Write(field);
    }

    private readonly record struct Target(string Hostname, IPAddress Address);
    private readonly record struct Observation(string Status, DateTime ObservedUtc);
}
