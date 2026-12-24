using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using DnsClient;
using DnsClient.Protocol;

namespace DomainScope.Core;

public sealed class LocalInterfaceInfo
{
    public string Interface { get; set; } = string.Empty;
    public string Address { get; set; } = string.Empty;
    public int PrefixLength { get; set; }
    public string Network { get; set; } = string.Empty;
    public string? Gateway { get; set; }
    public string? DnsSuffix { get; set; }
}

public sealed class DiscoveredHost
{
    public string Hostname { get; set; } = string.Empty;
    public string Ip { get; set; } = string.Empty;
    public List<string> Roles { get; set; } = [];
}

public sealed class AutoTargetPlan
{
    public IReadOnlyList<DiscoveredHost> Targets { get; init; } = [];
    public int DomainControllerTargets { get; init; }
    public int DnsTargets { get; init; }
    public int LocalSubnetTargets { get; init; }
    public int CidrTargets { get; init; }
    public string? Error { get; init; }
    public bool IsValid => Error is null;

    public static AutoTargetPlan Fail(string error) => new() { Error = error };
}

public sealed class AutoDiscoveryReport
{
    public string AssessmentId { get; init; } = string.Empty;
    public string Operator { get; init; } = string.Empty;
    public DateTime DetectedUtc { get; init; }
    public string DefaultDomain { get; init; } = string.Empty;
    public string DnsDomain { get; init; } = string.Empty;
    public List<LocalInterfaceInfo> LocalInterfaces { get; init; } = [];
    public List<string> DnsServers { get; init; } = [];
    public List<DiscoveredHost> DomainControllers { get; init; } = [];
    public List<string> CidrRanges { get; init; } = [];
    public bool IncludeLocalSubnet { get; init; }
    public List<DiscoveredHost> Targets { get; init; } = [];
    public string? Warning { get; init; }
}

/// <summary>Purely local detection of IPv4 interfaces, DNS servers and the default AD domain.</summary>
public static class AutoDiscovery
{
    public static IReadOnlyList<LocalInterfaceInfo> GetLocalInterfaces()
    {
        var results = new List<LocalInterfaceInfo>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            {
                continue;
            }

            IPInterfaceProperties properties;
            try { properties = nic.GetIPProperties(); }
            catch (NetworkInformationException) { continue; }

            var gateway = properties.GatewayAddresses
                .Select(g => g.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && IsUsableIPv4(a));
            var suffix = CleanSuffix(properties.DnsSuffix);

            foreach (var unicast in properties.UnicastAddresses)
            {
                var address = unicast.Address;
                if (address.AddressFamily != AddressFamily.InterNetwork || !IsUsableIPv4(address))
                    continue;
                if (unicast.IPv4Mask is null) continue;
                var prefixLength = GetPrefixLength(unicast.IPv4Mask);
                var network = GetNetworkAddress(address, prefixLength);
                results.Add(new LocalInterfaceInfo
                {
                    Interface = nic.Name,
                    Address = address.ToString(),
                    PrefixLength = prefixLength,
                    Network = $"{network}/{prefixLength}",
                    Gateway = gateway?.ToString(),
                    DnsSuffix = suffix
                });
            }
        }
        return results;
    }

    public static IReadOnlyList<IPAddress> GetLocalDnsServers()
    {
        var servers = new List<IPAddress>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            {
                continue;
            }

            IPInterfaceProperties properties;
            try { properties = nic.GetIPProperties(); }
            catch (NetworkInformationException) { continue; }

            foreach (var dns in properties.DnsAddresses)
            {
                if (dns.AddressFamily != AddressFamily.InterNetwork || !IsUsableIPv4(dns)) continue;
                if (seen.Add(dns.ToString())) servers.Add(dns);
            }
        }
        return servers;
    }

    public static bool TryDetectDomains(IReadOnlyList<LocalInterfaceInfo> interfaces,
        string? overrideDomain, out string loginDomain, out string dnsDomain, out string? error)
    {
        loginDomain = string.Empty;
        dnsDomain = string.Empty;
        error = null;

        var envNetbios = NormalizeDomainCandidate(Environment.GetEnvironmentVariable("USERDOMAIN"));
        var envDns = NormalizeDomainCandidate(Environment.GetEnvironmentVariable("USERDNSDOMAIN"));
        var suffix = interfaces.Select(i => NormalizeDomainCandidate(i.DnsSuffix))
            .FirstOrDefault(s => s is not null);

        if (!string.IsNullOrWhiteSpace(overrideDomain))
        {
            if (!ScopeValidator.TryNormalizeDomain(overrideDomain, out var normalized))
            {
                error = "--domain is not a valid domain name.";
                return false;
            }
            loginDomain = normalized;
            dnsDomain = normalized.Contains('.')
                ? normalized
                : FirstNonEmpty(envDns, suffix) ?? normalized;
            return true;
        }

        loginDomain = FirstNonEmpty(envNetbios, envDns, suffix) ?? string.Empty;
        dnsDomain = FirstNonEmpty(envDns, suffix, envNetbios) ?? string.Empty;
        return true;
    }

    public static async Task<List<DiscoveredHost>> DiscoverDomainControllersAsync(string dnsDomain,
        IReadOnlyList<IPAddress> dnsServers, CancellationToken cancellationToken)
    {
        var results = new List<DiscoveredHost>();
        if (string.IsNullOrWhiteSpace(dnsDomain)) return results;

        var clients = new List<LookupClient>();
        foreach (var server in dnsServers) clients.Add(CreateClient([server]));
        if (clients.Count == 0) clients.Add(CreateClient([]));

        var queryName = $"_ldap._tcp.dc._msdcs.{dnsDomain}";
        foreach (var client in clients)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var response = await client.QueryAsync(queryName, QueryType.SRV, QueryClass.IN, cancellationToken);
                var srvRecords = response.Answers.OfType<SrvRecord>().ToList();
                if (srvRecords.Count == 0) continue;

                var seenHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var seenAddresses = new HashSet<string>(StringComparer.Ordinal);
                foreach (var srv in srvRecords)
                {
                    var host = srv.Target.Value.Trim().TrimEnd('.');
                    if (host.Length == 0 || !seenHosts.Add(host)) continue;
                    foreach (var address in await ResolveIPv4Async(host, client, cancellationToken))
                    {
                        if (!seenAddresses.Add(address.ToString())) continue;
                        results.Add(new DiscoveredHost
                        {
                            Hostname = host.ToLowerInvariant(),
                            Ip = address.ToString(),
                            Roles = ["dc"]
                        });
                    }
                }
                if (results.Count > 0) break;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                // Try the next configured DNS server; discovery failures are reported as no DCs.
            }
        }
        return results;
    }

    public static async Task<string> ResolveHostLabelAsync(IPAddress address, CancellationToken cancellationToken)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(address)
                .WaitAsync(TimeSpan.FromSeconds(1), cancellationToken);
            var name = CleanSuffix(entry.HostName);
            if (!string.IsNullOrWhiteSpace(name) && !name.Equals(address.ToString(), StringComparison.OrdinalIgnoreCase))
                return name;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // Fall through to a deterministic synthetic label.
        }
        return "dns-" + address.ToString().Replace('.', '-');
    }

    private static async Task<List<IPAddress>> ResolveIPv4Async(string host, LookupClient client,
        CancellationToken cancellationToken)
    {
        try
        {
            var response = await client.QueryAsync(host, QueryType.A, QueryClass.IN, cancellationToken);
            var found = response.Answers.OfType<ARecord>()
                .Select(record => record.Address)
                .Where(address => address.AddressFamily == AddressFamily.InterNetwork)
                .Distinct()
                .ToList();
            if (found.Count > 0) return found;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // Fall back to the operating system resolver below.
        }

        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host)
                .WaitAsync(TimeSpan.FromSeconds(2), cancellationToken);
            return addresses.Where(a => a.AddressFamily == AddressFamily.InterNetwork).Distinct().ToList();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return [];
        }
    }

    private static LookupClient CreateClient(IPAddress[] servers)
    {
        LookupClientOptions options;
        if (servers.Length > 0)
        {
            options = new LookupClientOptions(servers);
        }
        else
        {
            options = new LookupClientOptions();
        }
        options.Timeout = TimeSpan.FromSeconds(2);
        options.Retries = 1;
        options.UseCache = false;
        options.ThrowDnsErrors = false;
        return new LookupClient(options);
    }

    private static string? NormalizeDomainCandidate(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var trimmed = value.Trim().TrimEnd('.');
        return ScopeValidator.TryNormalizeDomain(trimmed, out var normalized) ? normalized : null;
    }

    private static string? CleanSuffix(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var trimmed = value.Trim().TrimEnd('.');
        if (trimmed.Length is 0 or > 253 || trimmed.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))) return null;
        return trimmed;
    }

    private static string? FirstNonEmpty(params string?[] values) =>
        values.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));

    private static bool IsUsableIPv4(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var bytes = address.GetAddressBytes();
        if (bytes[0] == 0 || bytes[0] == 127 || bytes[0] >= 224) return false;
        if (bytes[0] == 169 && bytes[1] == 254) return false;
        return !address.Equals(IPAddress.Broadcast);
    }

    internal static uint ToUInt32(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    internal static IPAddress FromUInt32(uint value) =>
        new([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);

    internal static IPAddress GetNetworkAddress(IPAddress address, int prefixLength)
    {
        var mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        return FromUInt32(ToUInt32(address) & mask);
    }

    internal static int GetPrefixLength(IPAddress mask)
    {
        var value = ToUInt32(mask);
        var count = 0;
        while ((value & 0x80000000u) != 0)
        {
            count++;
            value <<= 1;
        }
        return count;
    }
}

/// <summary>Builds a bounded, deduplicated target list from discovery results and explicit inputs.</summary>
public static class AutoTargetPlanner
{
    public static AutoTargetPlan Build(
        IReadOnlyList<LocalInterfaceInfo> localInterfaces,
        IReadOnlyList<DiscoveredHost> domainControllers,
        IReadOnlyList<DiscoveredHost> dnsHosts,
        IReadOnlyList<string> explicitCidrs,
        bool includeLocalSubnet,
        int maxHosts)
    {
        if (maxHosts is < 1 or > 4096)
            return AutoTargetPlan.Fail("--max-hosts must be between 1 and 4096.");

        var targets = new List<DiscoveredHost>();
        var byIp = new Dictionary<string, DiscoveredHost>(StringComparer.Ordinal);
        var ownAddresses = new HashSet<string>(StringComparer.Ordinal);
        foreach (var iface in localInterfaces)
        {
            if (IPAddress.TryParse(iface.Address, out var own)) ownAddresses.Add(own.ToString());
        }

        void Add(IPAddress address, string? hostname, string role)
        {
            if (address.AddressFamily != AddressFamily.InterNetwork || !IsUsable(address)) return;
            var key = address.ToString();
            if (byIp.TryGetValue(key, out var existing))
            {
                if (!existing.Roles.Contains(role)) existing.Roles.Add(role);
                return;
            }
            var cleanHost = CleanHostname(hostname, key);
            var target = new DiscoveredHost { Hostname = cleanHost, Ip = key, Roles = [role] };
            byIp[key] = target;
            targets.Add(target);
        }

        foreach (var dc in domainControllers)
        {
            if (IPAddress.TryParse(dc.Ip, out var address)) Add(address, dc.Hostname, "dc");
        }
        foreach (var dns in dnsHosts)
        {
            if (IPAddress.TryParse(dns.Ip, out var address)) Add(address, dns.Hostname, "dns");
        }

        var normalizedCidrs = new List<string>();
        foreach (var rawCidr in explicitCidrs)
        {
            if (string.IsNullOrWhiteSpace(rawCidr) ||
                !IPNetwork.TryParse(rawCidr.Trim(), out var network) ||
                network.BaseAddress.AddressFamily != AddressFamily.InterNetwork)
            {
                return AutoTargetPlan.Fail($"CIDR '{rawCidr}' is not a valid IPv4 CIDR range.");
            }
            normalizedCidrs.Add(network.ToString());
            var range = GetHostRange(network.BaseAddress, network.PrefixLength);
            if (range.Count > (ulong)maxHosts)
            {
                return AutoTargetPlan.Fail(
                    $"CIDR {network} expands beyond --max-hosts ({maxHosts}).");
            }
            foreach (var address in Enumerate(range))
            {
                if (ownAddresses.Contains(address.ToString())) continue;
                Add(address, "ip-" + address.ToString().Replace('.', '-'), "cidr");
            }
        }

        if (includeLocalSubnet)
        {
            foreach (var iface in localInterfaces)
            {
                if (!IPAddress.TryParse(iface.Address, out var address) ||
                    address.AddressFamily != AddressFamily.InterNetwork)
                {
                    continue;
                }
                var prefix = iface.PrefixLength is >= 0 and <= 32 ? iface.PrefixLength : 24;
                if (prefix < 24)
                {
                    // Automatic subnet enumeration is capped at the local /24 to avoid broad sweeps.
                    prefix = 24;
                    var bytes = address.GetAddressBytes();
                    bytes[3] = 0;
                    address = new IPAddress(bytes);
                }
                var network = AutoDiscovery.GetNetworkAddress(address, prefix);
                var range = GetHostRange(network, prefix);
                foreach (var host in Enumerate(range))
                {
                    if (ownAddresses.Contains(host.ToString())) continue;
                    Add(host, "ip-" + host.ToString().Replace('.', '-'), "subnet");
                }
            }
        }

        if (targets.Count > maxHosts)
        {
            return AutoTargetPlan.Fail(
                $"Planned SMB targets ({targets.Count}) exceed --max-hosts ({maxHosts}).");
        }

        return new AutoTargetPlan
        {
            Targets = targets,
            DomainControllerTargets = targets.Count(t => t.Roles.Contains("dc")),
            DnsTargets = targets.Count(t => t.Roles.Contains("dns")),
            LocalSubnetTargets = targets.Count(t => t.Roles.Contains("subnet")),
            CidrTargets = targets.Count(t => t.Roles.Contains("cidr"))
        };
    }

    private static bool IsUsable(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        if (bytes[0] == 0 || bytes[0] == 127 || bytes[0] >= 224) return false;
        if (bytes[0] == 169 && bytes[1] == 254) return false;
        return !address.Equals(IPAddress.Broadcast);
    }

    private static string CleanHostname(string? hostname, string fallback)
    {
        if (string.IsNullOrWhiteSpace(hostname)) return fallback;
        var builder = new System.Text.StringBuilder();
        foreach (var c in hostname.Trim())
        {
            if (builder.Length >= 253) break;
            if (!char.IsControl(c) && !char.IsWhiteSpace(c)) builder.Append(char.ToLowerInvariant(c));
        }
        return builder.Length == 0 ? fallback : builder.ToString();
    }

    private static (uint Start, uint End, ulong Count) GetHostRange(IPAddress networkAddress, int prefixLength)
    {
        var network = AutoDiscovery.ToUInt32(networkAddress);
        var mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        network &= mask;
        var broadcast = network | ~mask;
        if (prefixLength >= 31)
            return (network, broadcast, 1UL << (32 - prefixLength));
        return (network + 1, broadcast - 1, (1UL << (32 - prefixLength)) - 2);
    }

    private static IEnumerable<IPAddress> Enumerate((uint Start, uint End, ulong Count) range)
    {
        for (var value = range.Start; ; value++)
        {
            yield return AutoDiscovery.FromUInt32(value);
            if (value == range.End) yield break;
        }
    }
}
