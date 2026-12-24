using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SMBLibrary;
using SMBLibrary.Client;
using SMBLibrary.RPC;
using SMBLibrary.Services;

namespace DomainScope.Core;

/// <summary>
/// Enumerates SMB share metadata for explicitly approved inventory targets. It does not list
/// directories, read or write files, follow DFS referrals, or search for credentials.
/// </summary>
public static class SmbEnumerator
{
    private const int MaxConcurrency = 16;
    private const int ExitIoError = 3;

    public static async Task<int> ExecuteAsync(string manifestPath, string outputPath,
        int timeoutMs, int maxHosts, string? domain, string? username, string? password,
        TextWriter stdout, TextWriter stderr)
    {
        if (ValidateOptions(timeoutMs, maxHosts, domain, username, password) is { } optionError)
        {
            stderr.WriteLine(optionError);
            return AssessmentController.ExitUsage;
        }

        var runId = Guid.NewGuid().ToString("N");
        var counts = InitializeCounts();
        var operatorName = "unknown";
        string? outputDirectory = null;

        void Audit(string @event, string status, IReadOnlyList<string> reasons) =>
            AuditLog.Append(outputDirectory!, runId, operatorName, @event, status, reasons, counts);

        int Reject(params IReadOnlyList<string> reasons)
        {
            Audit("smb_enum_rejected", "rejected", reasons);
            foreach (var reason in reasons) stderr.WriteLine(reason);
            stderr.WriteLine("SMB enumeration stopped before any connections were attempted.");
            return AssessmentController.ExitInvalidScope;
        }

        try
        {
            outputPath = Path.GetFullPath(outputPath);
            outputDirectory = Path.GetDirectoryName(outputPath);
            if (outputDirectory is null || !IsValidReportPath(outputPath, outputDirectory))
            {
                stderr.WriteLine("SMB enumeration requires local report and audit paths without links.");
                return ExitIoError;
            }

            manifestPath = Path.GetFullPath(manifestPath);
            if (!LocalFilePath.IsLocal(manifestPath))
                return Reject("SMB enumeration requires a local manifest path without links.");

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
                return Reject("SMB enumeration requires an assets CSV declared in inputFiles.");
            }

            var targets = new List<SmbTarget>();
            var rejection = SmbTargetSelector.SelectTargets(inventoryPath, scope, maxHosts, counts, targets);
            if (rejection is not null) return Reject(rejection);

            return await RunTargetsAsync(targets, outputPath, outputDirectory, runId, operatorName,
                timeoutMs, domain, username, password, counts, stdout, stderr);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return FailIo(outputDirectory, runId, operatorName, counts, stderr, ex);
        }
    }

    /// <summary>
    /// Runs share enumeration on an already-approved in-memory target list, such as the targets
    /// approved by the auto-discovery workflow.
    /// </summary>
    public static async Task<int> ExecuteTargetsAsync(IReadOnlyList<SmbTarget> targets,
        string outputPath, string auditDirectory, string runId, string operatorName,
        int timeoutMs, int maxHosts, string? domain, string? username, string? password,
        TextWriter stdout, TextWriter stderr)
    {
        if (ValidateOptions(timeoutMs, maxHosts, domain, username, password) is { } optionError)
        {
            stderr.WriteLine(optionError);
            return AssessmentController.ExitUsage;
        }
        if (targets.Count > maxHosts)
        {
            stderr.WriteLine("SMB enumeration target count exceeds --max-hosts.");
            return AssessmentController.ExitUsage;
        }

        string fullOutput;
        string fullAuditDirectory;
        try
        {
            fullOutput = Path.GetFullPath(outputPath);
            fullAuditDirectory = Path.GetFullPath(auditDirectory);
            if (!IsValidReportPath(fullOutput, fullAuditDirectory))
            {
                stderr.WriteLine("SMB enumeration requires local report and audit paths without links.");
                return ExitIoError;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            stderr.WriteLine("SMB enumeration requires valid local report and audit paths.");
            return ExitIoError;
        }

        var counts = InitializeCounts();
        counts["rowsRead"] = targets.Count;
        counts["eligibleTargets"] = targets.Count;
        try
        {
            return await RunTargetsAsync(targets, fullOutput, fullAuditDirectory, runId, operatorName,
                timeoutMs, domain, username, password, counts, stdout, stderr);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return FailIo(fullAuditDirectory, runId, operatorName, counts, stderr, ex);
        }
    }

    private static async Task<int> RunTargetsAsync(IReadOnlyList<SmbTarget> targets, string outputPath,
        string auditDirectory, string runId, string operatorName, int timeoutMs, string? domain,
        string? username, string? password, Dictionary<string, int> counts, TextWriter stdout,
        TextWriter stderr)
    {
        void Audit(string @event, string status, IReadOnlyList<string> reasons) =>
            AuditLog.Append(auditDirectory, runId, operatorName, @event, status, reasons, counts);

        try
        {
            Audit("smb_enum_started", "accepted", []);
            var options = new EnumerationOptions(timeoutMs, domain ?? string.Empty,
                username ?? string.Empty, password ?? string.Empty);
            var observations = new TargetObservation[targets.Count];
            using (var writer = new StreamWriter(new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write)))
            {
                writer.NewLine = "\r\n";
                await Parallel.ForAsync(0, targets.Count, new ParallelOptions
                {
                    MaxDegreeOfParallelism = MaxConcurrency
                }, async (i, _) => observations[i] = await ObserveAsync(targets[i], options));

                WriteHeader(writer);
                for (var i = 0; i < targets.Count; i++)
                {
                    var target = targets[i];
                    var observation = observations[i];
                    RecordHostCount(counts, observation.Status);
                    WriteRow(writer, target.Hostname, target.Address.ToString(), "host", string.Empty,
                        string.Empty, string.Empty, observation.Status, observation.Detail, observation.ObservedUtc);
                    foreach (var share in observation.Shares)
                    {
                        counts["sharesEnumerated"]++;
                        if (share.Status == "tree_connect_ok") counts["sharesAccessible"]++;
                        else if (share.Status == "access_denied") counts["sharesDenied"]++;
                        else counts["sharesOther"]++;
                        WriteRow(writer, target.Hostname, target.Address.ToString(), "share", share.Name,
                            share.Type, share.Flags, share.Status, share.Remark, observation.ObservedUtc);
                    }
                }
            }
            Audit("smb_enum_completed", "completed", []);
            stdout.WriteLine($"SMB enumeration: {targets.Count} unique targets, {counts["enumerated"]} enumerated, " +
                $"{counts["authFailed"]} auth failed, {counts["sharesEnumerated"]} shares " +
                $"({counts["sharesAccessible"]} tree-connect ok, {counts["sharesDenied"]} denied).");
            return AssessmentController.ExitOk;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return FailIo(auditDirectory, runId, operatorName, counts, stderr, ex);
        }
    }

    private static int FailIo(string? auditDirectory, string runId, string operatorName,
        Dictionary<string, int> counts, TextWriter stderr, Exception ex)
    {
        const string reason = "SMB enumeration could not access a local file or write the report or audit.";
        if (auditDirectory is not null)
        {
            try
            {
                AuditLog.Append(auditDirectory, runId, operatorName, "smb_enum_failed", "failed",
                    [reason], counts);
            }
            catch (Exception auditError) when (auditError is IOException or UnauthorizedAccessException or ArgumentException)
            {
                // The audit may itself be unavailable. Do not expose file or row contents.
            }
        }
        if (ex is ArgumentException) stderr.WriteLine("SMB enumeration received an invalid local path.");
        else stderr.WriteLine(reason);
        return ExitIoError;
    }

    private static string? ValidateOptions(int timeoutMs, int maxHosts, string? domain,
        string? username, string? password)
    {
        if (timeoutMs is < 100 or > 30000 || maxHosts is < 1 or > 4096)
        {
            return "smb-enum requires --timeout-ms in 100..30000 and --max-hosts in 1..4096.";
        }
        if (!IsSafeLabel(domain, 256) || !IsSafeLabel(username, 256) ||
            (string.IsNullOrEmpty(username) && !string.IsNullOrEmpty(password)))
        {
            return "smb-enum credentials require valid domain and username values.";
        }
        return null;
    }

    private static Dictionary<string, int> InitializeCounts() => new()
    {
        ["rowsRead"] = 0,
        ["invalidRows"] = 0,
        ["outOfScopeRows"] = 0,
        ["duplicateRows"] = 0,
        ["eligibleTargets"] = 0,
        ["enumerated"] = 0,
        ["closed"] = 0,
        ["timeout"] = 0,
        ["negotiateFailed"] = 0,
        ["authFailed"] = 0,
        ["shareEnumFailed"] = 0,
        ["protocolError"] = 0,
        ["sharesEnumerated"] = 0,
        ["sharesAccessible"] = 0,
        ["sharesDenied"] = 0,
        ["sharesOther"] = 0
    };

    private static bool IsValidReportPath(string outputPath, string auditDirectory)
    {
        if (Path.GetDirectoryName(outputPath) is null) return false;
        if (Path.GetFileName(outputPath).Equals("audit.jsonl", StringComparison.OrdinalIgnoreCase))
            return false;
        return LocalFilePath.IsLocal(outputPath) &&
            LocalFilePath.IsLocal(Path.Combine(auditDirectory, "audit.jsonl"));
    }

    private static async Task<TargetObservation> ObserveAsync(SmbTarget target, EnumerationOptions options)
    {
        var observedUtc = DateTime.UtcNow;
        string portStatus;
        try
        {
            using var socket = new Socket(target.Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            using var deadline = new CancellationTokenSource(options.TimeoutMs);
            await socket.ConnectAsync(new IPEndPoint(target.Address, 445), deadline.Token);
            portStatus = "open";
        }
        catch (SocketException)
        {
            portStatus = "closed";
        }
        catch (OperationCanceledException)
        {
            portStatus = "timeout";
        }

        if (portStatus != "open") return TargetObservation.Failed(portStatus, observedUtc);

        try
        {
            return await Task.Run(() => Enumerate(target, options, observedUtc));
        }
        catch (Exception ex)
        {
            return TargetObservation.Failed("protocol_error", observedUtc, ex.GetType().Name);
        }
    }

    private static TargetObservation Enumerate(SmbTarget target, EnumerationOptions options, DateTime observedUtc)
    {
        SMB2Client? client = null;
        try
        {
            // DFS referrals are disabled so every connection stays on the selected in-scope IP.
            client = new SMB2Client(options.TimeoutMs, enableSMB311Support: true, resolveDfsNamespace: false);
            if (!client.Connect(target.Address, SMBTransportType.DirectTCPTransport))
                return TargetObservation.Failed("negotiate_failed", observedUtc);

            var loginStatus = client.Login(options.Domain, options.UserName, options.Password);
            if (loginStatus != NTStatus.STATUS_SUCCESS)
                return TargetObservation.Failed("auth_failed", observedUtc, loginStatus.ToString());

            var shares = EnumerateShares(client, target.Address.ToString(), out var enumStatus);
            if (shares is null)
                return TargetObservation.Failed("share_enum_failed", observedUtc, enumStatus.ToString());

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var shareObservations = new List<ShareObservation>();
            foreach (var entry in shares)
            {
                var name = CleanText(entry.NetName?.Value, 256);
                if (name.Length == 0 || !seen.Add(name)) continue;
                var remark = CleanText(entry.Remark?.Value, 512);
                var type = FormatShareType(entry.ShareType.ShareType);
                var flags = FormatShareFlags(entry.ShareType);
                var access = name.Equals("IPC$", StringComparison.OrdinalIgnoreCase)
                    ? "tree_connect_ok"
                    : TestTreeConnect(client, name);
                shareObservations.Add(new ShareObservation(name, type, flags, access, remark));
            }

            var authMode = options.UserName.Length == 0 ? "anonymous" : "credentials";
            return new TargetObservation("enumerated", authMode, observedUtc, shareObservations);
        }
        catch (Exception ex)
        {
            return TargetObservation.Failed("protocol_error", observedUtc, ex.GetType().Name);
        }
        finally
        {
            if (client is not null)
            {
                try { client.Logoff(); } catch { /* Session cleanup is best-effort. */ }
                try { client.Disconnect(); } catch { /* Socket cleanup is best-effort. */ }
            }
        }
    }

    private static List<ShareInfo1Entry>? EnumerateShares(SMB2Client client, string serverName,
        out NTStatus status)
    {
        status = NTStatus.STATUS_SUCCESS;
        var pipe = client.TreeConnect("IPC$", out var treeStatus);
        if (pipe is null)
        {
            status = treeStatus;
            return null;
        }

        object? pipeHandle = null;
        try
        {
            status = NamedPipeHelper.BindPipe(pipe, ServerService.ServicePipeName,
                ServerService.ServiceInterfaceGuid, ServerService.ServiceVersion,
                out pipeHandle, out var maxTransmitFragmentSize);
            if (status != NTStatus.STATUS_SUCCESS) return null;

            var request = new NetrShareEnumRequest
            {
                InfoStruct = new ShareEnum { Level = 1, Info = new ShareInfo1Container() },
                PreferedMaximumLength = uint.MaxValue,
                ServerName = @"\\" + serverName
            };
            var requestPdu = new RequestPDU
            {
                Flags = PacketFlags.FirstFragment | PacketFlags.LastFragment,
                OpNum = (ushort)ServerServiceOpName.NetrShareEnum,
                Data = request.GetBytes()
            };
            requestPdu.DataRepresentation.CharacterFormat = CharacterFormat.ASCII;
            requestPdu.DataRepresentation.ByteOrder = ByteOrder.LittleEndian;
            requestPdu.DataRepresentation.FloatingPointRepresentation = FloatingPointRepresentation.IEEE;
            requestPdu.AllocationHint = (uint)requestPdu.Data.Length;

            status = pipe.DeviceIOControl(pipeHandle, (uint)IoControlCode.FSCTL_PIPE_TRANSCEIVE,
                requestPdu.GetBytes(), out var output, maxTransmitFragmentSize);
            // STATUS_BUFFER_OVERFLOW is a success indication for FSCTL_PIPE_TRANSCEIVE.
            if (status != NTStatus.STATUS_SUCCESS && status != NTStatus.STATUS_BUFFER_OVERFLOW) return null;

            var responsePdu = RPCPDU.GetPDU(output, 0) as ResponsePDU;
            if (responsePdu is null)
            {
                status = NTStatus.STATUS_NOT_SUPPORTED;
                return null;
            }
            var responseData = responsePdu.Data;
            while ((responsePdu.Flags & PacketFlags.LastFragment) == 0)
            {
                status = pipe.ReadFile(out var fragment, pipeHandle, 0, maxTransmitFragmentSize);
                if (status != NTStatus.STATUS_SUCCESS) return null;
                responsePdu = RPCPDU.GetPDU(fragment, 0) as ResponsePDU;
                if (responsePdu is null)
                {
                    status = NTStatus.STATUS_NOT_SUPPORTED;
                    return null;
                }
                responseData = Concat(responseData, responsePdu.Data);
            }

            var response = new NetrShareEnumResponse(responseData);
            if (response.InfoStruct.Info is ShareInfo1Container container &&
                container.Entries is not null)
            {
                var result = new List<ShareInfo1Entry>();
                foreach (ShareInfo1Entry entry in container.Entries) result.Add(entry);
                return result;
            }
            status = response.Result == Win32Error.ERROR_ACCESS_DENIED
                ? NTStatus.STATUS_ACCESS_DENIED
                : NTStatus.STATUS_NOT_SUPPORTED;
            return null;
        }
        catch (Exception)
        {
            status = NTStatus.STATUS_NOT_SUPPORTED;
            return null;
        }
        finally
        {
            if (pipeHandle is not null)
            {
                try { pipe.CloseFile(pipeHandle); } catch { /* Pipe cleanup is best-effort. */ }
            }
            try { pipe.Disconnect(); } catch { /* Tree cleanup is best-effort. */ }
        }
    }

    private static string TestTreeConnect(SMB2Client client, string shareName)
    {
        if (!client.IsConnected) return "error_disconnected";
        try
        {
            var store = client.TreeConnect(shareName, out var status);
            if (store is null)
            {
                return status switch
                {
                    NTStatus.STATUS_ACCESS_DENIED => "access_denied",
                    NTStatus.STATUS_BAD_NETWORK_NAME or NTStatus.STATUS_NETWORK_NAME_DELETED or
                        NTStatus.STATUS_OBJECT_NAME_NOT_FOUND => "not_found",
                    NTStatus.STATUS_LOGON_FAILURE => "session_rejected",
                    _ => "error_" + status
                };
            }
            try { store.Disconnect(); } catch { /* Tree cleanup is best-effort. */ }
            return "tree_connect_ok";
        }
        catch (Exception ex)
        {
            return "error_" + ex.GetType().Name;
        }
    }

    private static byte[] Concat(byte[] first, byte[] second)
    {
        var result = new byte[first.Length + second.Length];
        Buffer.BlockCopy(first, 0, result, 0, first.Length);
        Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
        return result;
    }

    private static string FormatShareType(ShareType shareType) => shareType switch
    {
        ShareType.DiskDrive => "disk",
        ShareType.PrintQueue => "print",
        ShareType.CommunicationDevice => "device",
        ShareType.IPC => "ipc",
        ShareType.ClusterShare => "cluster",
        ShareType.ScaleOutClusterShare => "scaleout",
        ShareType.DfsShareInCluster => "dfs",
        _ => ((uint)shareType).ToString(CultureInfo.InvariantCulture)
    };

    private static string FormatShareFlags(ShareTypeExtended shareType)
    {
        if (shareType.IsSpecial && shareType.IsTemporary) return "special;temporary";
        if (shareType.IsSpecial) return "special";
        if (shareType.IsTemporary) return "temporary";
        return "normal";
    }

    private static string CleanText(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        var builder = new StringBuilder(Math.Min(value.Length, maxLength));
        foreach (var c in value)
        {
            if (builder.Length >= maxLength) break;
            builder.Append(char.IsControl(c) ? ' ' : c);
        }
        return builder.ToString().Trim();
    }

    private static bool IsSafeLabel(string? value, int maxLength)
    {
        return value is null || (value.Length <= maxLength && !value.Any(char.IsControl));
    }

    private static void RecordHostCount(Dictionary<string, int> counts, string status)
    {
        switch (status)
        {
            case "enumerated": counts["enumerated"]++; break;
            case "closed": counts["closed"]++; break;
            case "timeout": counts["timeout"]++; break;
            case "negotiate_failed": counts["negotiateFailed"]++; break;
            case "auth_failed": counts["authFailed"]++; break;
            case "share_enum_failed": counts["shareEnumFailed"]++; break;
            default: counts["protocolError"]++; break;
        }
    }

    private static void WriteHeader(TextWriter writer) =>
        writer.WriteLine("hostname,ip,rowType,shareName,shareType,shareFlags,status,detail,observedUtc");

    private static void WriteRow(TextWriter writer, string hostname, string ip, string rowType,
        string shareName, string shareType, string shareFlags, string status, string detail, DateTime observedUtc)
    {
        var fields = new[] { hostname, ip, rowType, shareName, shareType, shareFlags, status, detail,
            observedUtc.ToString("O", CultureInfo.InvariantCulture) };
        for (var i = 0; i < fields.Length; i++)
        {
            if (i > 0) writer.Write(',');
            CsvField.Write(writer, fields[i]);
        }
        writer.WriteLine();
    }

    private sealed class EnumerationOptions
    {
        public EnumerationOptions(int timeoutMs, string domain, string userName, string password)
        {
            TimeoutMs = timeoutMs;
            Domain = domain;
            UserName = userName;
            Password = password;
        }

        public int TimeoutMs { get; }
        public string Domain { get; }
        public string UserName { get; }
        public string Password { get; }

        public override string ToString() => $"{Domain}\\{UserName} (credentials redacted)";
    }

    private sealed record ShareObservation(string Name, string Type, string Flags, string Status, string Remark);

    private sealed record TargetObservation(string Status, string Detail, DateTime ObservedUtc,
        IReadOnlyList<ShareObservation> Shares)
    {
        public static TargetObservation Failed(string status, DateTime observedUtc, string detail = "") =>
            new(status, detail, observedUtc, []);
    }
}
