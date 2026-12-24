using System.Net;
using System.Net.Sockets;
using Microsoft.VisualBasic.FileIO;

namespace DomainScope.Core;

public sealed record SmbTarget(string Hostname, IPAddress Address);

/// <summary>Selects unique in-scope host/IP pairs from the declared asset inventory.</summary>
public static class SmbTargetSelector
{
    public static string? SelectTargets(string inventoryPath, NormalizedScope scope, int maxHosts,
        Dictionary<string, int> counts, List<SmbTarget> targets)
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
                    return "Eligible SMB targets exceed --max-hosts.";
                }
                targets.Add(new SmbTarget(hostname, address));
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
}
