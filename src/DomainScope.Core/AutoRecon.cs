using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace DomainScope.Core;

/// <summary>
/// Auto workflow: inspect local IPv4/domain configuration, discover DC/DNS targets and a bounded
/// set of local addresses, ask for scope approval, then run the existing SMB share enumerator.
/// </summary>
public static class AutoRecon
{
    private const int ExitIoError = 3;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    public static async Task<int> ExecuteAsync(string outputDirectory, string? domainOverride,
        string? username, string? password, IReadOnlyList<string> explicitCidrs,
        bool includeLocalSubnet, bool assumeYes, int timeoutMs, int maxHosts,
        TextWriter stdout, TextWriter stderr)
    {
        if (timeoutMs is < 100 or > 30000 || maxHosts is < 1 or > 4096)
        {
            stderr.WriteLine("auto requires --timeout-ms in 100..30000 and --max-hosts in 1..4096.");
            return AssessmentController.ExitUsage;
        }
        if (!string.IsNullOrWhiteSpace(domainOverride) &&
            !ScopeValidator.TryNormalizeDomain(domainOverride, out _))
        {
            stderr.WriteLine("--domain is not a valid domain name.");
            return AssessmentController.ExitUsage;
        }
        if (username is not null && (username.Length > 256 || username.Any(char.IsControl)))
        {
            stderr.WriteLine("--username is invalid.");
            return AssessmentController.ExitUsage;
        }
        if (password is not null && string.IsNullOrEmpty(username))
        {
            stderr.WriteLine("--password-env requires --username.");
            return AssessmentController.ExitUsage;
        }
        if (Console.IsInputRedirected && !string.IsNullOrEmpty(username) && password is null)
        {
            stderr.WriteLine("auto with a username requires --password-env when standard input is redirected.");
            return AssessmentController.ExitUsage;
        }
        foreach (var rawCidr in explicitCidrs)
        {
            if (string.IsNullOrWhiteSpace(rawCidr) ||
                !IPNetwork.TryParse(rawCidr.Trim(), out var parsedCidr) ||
                parsedCidr.BaseAddress.AddressFamily != AddressFamily.InterNetwork)
            {
                stderr.WriteLine("--cidr must be a valid IPv4 CIDR range.");
                return AssessmentController.ExitUsage;
            }
        }

        var runId = Guid.NewGuid().ToString("N");
        var operatorName = SafeOperator(Environment.UserName);
        var counts = new Dictionary<string, int>
        {
            ["localInterfaces"] = 0,
            ["dnsServers"] = 0,
            ["domainControllers"] = 0,
            ["targets"] = 0,
            ["domainControllerTargets"] = 0,
            ["dnsTargets"] = 0,
            ["localSubnetTargets"] = 0,
            ["cidrTargets"] = 0
        };

        string fullOutput;
        try
        {
            fullOutput = Path.GetFullPath(outputDirectory);
            if (Path.GetDirectoryName(fullOutput) is null ||
                !LocalFilePath.IsLocal(fullOutput) ||
                !LocalFilePath.IsLocal(Path.Combine(fullOutput, "audit.jsonl")) ||
                !LocalFilePath.IsLocal(Path.Combine(fullOutput, "discovery.json")) ||
                !LocalFilePath.IsLocal(Path.Combine(fullOutput, "smb-enum.csv")))
            {
                stderr.WriteLine("auto requires a local output directory without links.");
                return ExitIoError;
            }
            Directory.CreateDirectory(fullOutput);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            stderr.WriteLine("auto could not create the local output directory.");
            return ExitIoError;
        }

        void Audit(string @event, string status, IReadOnlyList<string> reasons)
        {
            try
            {
                AuditLog.Append(fullOutput, runId, operatorName, @event, status, reasons, counts);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                // Audit failures must not expose raw rows.
            }
        }

        int Reject(params string[] reasons)
        {
            Audit("auto_rejected", "rejected", reasons);
            foreach (var reason in reasons) stderr.WriteLine(reason);
            stderr.WriteLine("Auto workflow stopped before any SMB connections were attempted.");
            return AssessmentController.ExitInvalidScope;
        }

        var interfaces = AutoDiscovery.GetLocalInterfaces();
        var dnsAddresses = AutoDiscovery.GetLocalDnsServers();
        if (!AutoDiscovery.TryDetectDomains(interfaces, domainOverride, out var loginDomain,
                out var dnsDomain, out var domainError))
        {
            return Reject(domainError ?? "Default domain detection failed.");
        }

        counts["localInterfaces"] = interfaces.Count;
        counts["dnsServers"] = dnsAddresses.Count;

        string? warning = null;
        var domainControllers = new List<DiscoveredHost>();
        if (!string.IsNullOrWhiteSpace(dnsDomain))
        {
            using var discoveryCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            try
            {
                domainControllers = await AutoDiscovery.DiscoverDomainControllersAsync(
                    dnsDomain, dnsAddresses, discoveryCts.Token);
                if (domainControllers.Count == 0)
                    warning = "No domain controllers discovered via the AD LDAP SRV record.";
            }
            catch (OperationCanceledException)
            {
                warning = "Domain controller discovery timed out.";
            }
        }
        else
        {
            warning = "No Active Directory DNS domain detected; domain controller discovery skipped.";
        }

        var dnsHosts = new List<DiscoveredHost>();
        foreach (var address in dnsAddresses)
        {
            string label;
            try
            {
                using var lookupCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                label = await AutoDiscovery.ResolveHostLabelAsync(address, lookupCts.Token);
            }
            catch (OperationCanceledException)
            {
                label = "dns-" + address.ToString().Replace('.', '-');
            }
            dnsHosts.Add(new DiscoveredHost { Hostname = label, Ip = address.ToString(), Roles = ["dns"] });
        }

        var plan = AutoTargetPlanner.Build(interfaces, domainControllers, dnsHosts, explicitCidrs,
            includeLocalSubnet, maxHosts);
        if (!plan.IsValid) return Reject(plan.Error!);

        counts["domainControllers"] = domainControllers.Count;
        counts["targets"] = plan.Targets.Count;
        counts["domainControllerTargets"] = plan.DomainControllerTargets;
        counts["dnsTargets"] = plan.DnsTargets;
        counts["localSubnetTargets"] = plan.LocalSubnetTargets;
        counts["cidrTargets"] = plan.CidrTargets;

        stdout.WriteLine("Auto discovery:");
        if (interfaces.Count == 0)
        {
            stdout.WriteLine("  Local IPv4: none detected");
        }
        else
        {
            foreach (var iface in interfaces)
            {
                var gateway = string.IsNullOrWhiteSpace(iface.Gateway) ? string.Empty : $", gateway {iface.Gateway}";
                stdout.WriteLine($"  Local IPv4: {iface.Address}/{iface.PrefixLength} on {iface.Interface} " +
                    $"({iface.Network}{gateway})");
            }
        }
        stdout.WriteLine($"  Default domain: {(loginDomain.Length > 0 ? loginDomain : "(not detected)")}" +
            (dnsDomain.Length > 0 && !dnsDomain.Equals(loginDomain, StringComparison.OrdinalIgnoreCase)
                ? $" (DNS: {dnsDomain})" : string.Empty));
        stdout.WriteLine($"  DNS servers: {(dnsAddresses.Count > 0 ? string.Join(", ", dnsAddresses) : "none")}");
        stdout.WriteLine($"  Domain controllers: {(domainControllers.Count > 0 ? string.Join(", ", domainControllers.Select(d => $"{d.Hostname} ({d.Ip})")) : "none discovered")}");
        stdout.WriteLine($"  Planned SMB targets: {plan.Targets.Count} " +
            $"(DC {plan.DomainControllerTargets}, DNS {plan.DnsTargets}, " +
            $"local subnet {plan.LocalSubnetTargets}, CIDR {plan.CidrTargets}; limit {maxHosts})");
        if (warning is not null) stdout.WriteLine($"  Warning: {warning}");

        if (!assumeYes)
        {
            if (Console.IsInputRedirected)
            {
                return Reject("auto requires --yes when standard input is redirected.");
            }
            stdout.Write("Proceed with SMB share enumeration of these targets? [y/N]: ");
            var answer = Console.ReadLine();
            if (answer is null || !(answer.Trim().Equals("y", StringComparison.OrdinalIgnoreCase) ||
                                    answer.Trim().Equals("yes", StringComparison.OrdinalIgnoreCase)))
            {
                return Reject("Operator did not approve the discovered SMB target scope.");
            }
        }

        var authUsername = username;
        var authPassword = password;
        if (!Console.IsInputRedirected && authUsername is null)
        {
            var suggested = SafeOperator(Environment.UserName);
            stdout.Write($"Username [{suggested}]: ");
            var entered = Console.ReadLine();
            if (entered is null) return Reject("Username input was not provided.");
            authUsername = entered.Trim();
            if (authUsername.Length == 0) authUsername = suggested;
        }
        if (!Console.IsInputRedirected && !string.IsNullOrEmpty(authUsername) && authPassword is null)
        {
            stdout.Write("Password: ");
            authPassword = ReadMaskedPassword();
            stdout.WriteLine();
        }
        if (Console.IsInputRedirected && !string.IsNullOrEmpty(authUsername) && authPassword is null)
        {
            stderr.WriteLine("auto with a username requires --password-env when standard input is redirected.");
            return AssessmentController.ExitUsage;
        }
        if (authUsername is not null && !Console.IsInputRedirected && authUsername.Length == 0)
        {
            authUsername = null;
            authPassword = null;
        }
        if (authUsername is null) authPassword = null;

        var report = new AutoDiscoveryReport
        {
            AssessmentId = "AUTO-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" + runId[..8],
            Operator = operatorName,
            DetectedUtc = DateTime.UtcNow,
            DefaultDomain = loginDomain,
            DnsDomain = dnsDomain,
            LocalInterfaces = interfaces.ToList(),
            DnsServers = dnsAddresses.Select(a => a.ToString()).ToList(),
            DomainControllers = domainControllers,
            CidrRanges = explicitCidrs.ToList(),
            IncludeLocalSubnet = includeLocalSubnet,
            Targets = plan.Targets.ToList(),
            Warning = warning
        };
        try
        {
            var discoveryPath = Path.Combine(fullOutput, "discovery.json");
            using var stream = new FileStream(discoveryPath, FileMode.CreateNew, FileAccess.Write);
            JsonSerializer.Serialize(stream, report, JsonOptions);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            Audit("auto_failed", "failed", ["auto could not write discovery.json."]);
            stderr.WriteLine("auto could not write discovery.json.");
            return ExitIoError;
        }

        Audit("auto_discovery_completed", "accepted", []);
        var smbTargets = plan.Targets
            .Select(t => new SmbTarget(t.Hostname, IPAddress.Parse(t.Ip)))
            .ToList();
        return await SmbEnumerator.ExecuteTargetsAsync(smbTargets,
            Path.Combine(fullOutput, "smb-enum.csv"), fullOutput, runId, operatorName,
            timeoutMs, maxHosts, loginDomain, authUsername, authPassword, stdout, stderr);
    }

    private static string SafeOperator(string value)
    {
        var cleaned = new string(value.Where(c => !char.IsControl(c) && c is not ('/' or '\\')).ToArray());
        return cleaned.Length is 0 or > 128 ? "unknown" : cleaned.Trim();
    }

    private static string ReadMaskedPassword()
    {
        var builder = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key;
            try
            {
                key = Console.ReadKey(intercept: true);
            }
            catch (InvalidOperationException)
            {
                return Console.ReadLine() ?? string.Empty;
            }
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (builder.Length > 0) builder.Length--;
                continue;
            }
            if (!char.IsControl(key.KeyChar)) builder.Append(key.KeyChar);
        }
        return builder.ToString();
    }
}
