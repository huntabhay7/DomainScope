using System.Net;
using System.Text;

namespace DomainScope.Core;

/// <summary>Validates the approved scope and declared inputs without reading record contents.</summary>
public static class ScopeValidator
{
    private static readonly HashSet<string> AllowedInputRoles = new(StringComparer.Ordinal)
    {
        "assets", "dns", "directory", "gpo", "smb", "dlp"
    };

    private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".csv", ".json"
    };

    public static ValidationResult Validate(AssessmentManifest manifest, string manifestDirectory,
        bool requireLocalInputs = false)
    {
        var errors = new List<string>();

        var assessmentId = SanitizeIdentifier(manifest.AssessmentId, "assessmentId", errors);

        var operatorName = manifest.Operator ?? Environment.UserName;
        if (operatorName.Length is 0 or > 128 || operatorName.Any(char.IsControl) ||
            operatorName.Contains('/') || operatorName.Contains('\\'))
        {
            errors.Add("operator is invalid.");
        }
        else
        {
            operatorName = operatorName.Trim();
        }

        var domains = new List<string>();
        var seenDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (manifest.ApprovedDomains.Count == 0)
        {
            errors.Add("approvedDomains must contain at least one approved domain.");
        }
        for (var i = 0; i < manifest.ApprovedDomains.Count; i++)
        {
            if (TryNormalizeDomain(manifest.ApprovedDomains[i], out var normalized) &&
                seenDomains.Add(normalized))
            {
                domains.Add(normalized);
            }
            else
            {
                errors.Add($"approvedDomains[{i}] is not a valid or unique DNS domain.");
            }
        }

        var ranges = new List<string>();
        var seenRanges = new HashSet<string>(StringComparer.Ordinal);
        if (manifest.CidrRanges.Count == 0)
        {
            errors.Add("cidrRanges must contain at least one CIDR range.");
        }
        for (var i = 0; i < manifest.CidrRanges.Count; i++)
        {
            if (TryNormalizeCidr(manifest.CidrRanges[i], out var normalized) &&
                seenRanges.Add(normalized))
            {
                ranges.Add(normalized);
            }
            else
            {
                errors.Add($"cidrRanges[{i}] is not a valid or unique CIDR range.");
            }
        }

        var inputFiles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (manifest.InputFiles.Count == 0)
        {
            errors.Add("inputFiles must declare at least one export.");
        }
        foreach (var (role, path) in manifest.InputFiles)
        {
            if (!AllowedInputRoles.Contains(role))
            {
                errors.Add("inputFiles contains an unapproved source role.");
                continue;
            }
            if (!TryResolveInputPath(path, manifestDirectory, out var fullPath))
            {
                errors.Add($"inputFiles.{role} is not an existing relative CSV or JSON export.");
                continue;
            }
            if (requireLocalInputs && !LocalFilePath.IsLocal(fullPath))
            {
                errors.Add("inputFiles contains a non-local export or a filesystem link.");
                continue;
            }
            if (!inputFiles.TryAdd(role, fullPath))
            {
                errors.Add("inputFiles contains a duplicate source role.");
            }
        }

        if (manifest.RetentionDays is < 1 or > 365)
        {
            errors.Add("retentionDays must be between 1 and 365.");
        }

        if (errors.Count > 0)
        {
            return new ValidationResult { Errors = errors };
        }

        return new ValidationResult
        {
            Scope = new NormalizedScope
            {
                AssessmentId = assessmentId,
                Operator = operatorName,
                ApprovedDomains = domains,
                CidrRanges = ranges,
                InputFiles = inputFiles,
                RetentionDays = manifest.RetentionDays
            }
        };
    }

    private static string SanitizeIdentifier(string value, string field, List<string> errors)
    {
        if (value.Length is 0 or > 64 ||
            !value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
        {
            errors.Add($"{field} is invalid.");
            return string.Empty;
        }
        return value;
    }

    internal static bool TryNormalizeDomain(string? value, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(value) || value.Length > 253)
        {
            return false;
        }

        var candidate = value.Trim().TrimEnd('.').ToLowerInvariant();
        if (candidate.Length == 0)
        {
            return false;
        }

        var labels = candidate.Split('.');
        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-' ||
                !label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
            {
                return false;
            }
        }

        normalized = candidate;
        return true;
    }

    private static bool TryNormalizeCidr(string? value, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(value) || !value.Contains('/'))
        {
            return false;
        }
        if (!IPNetwork.TryParse(value.Trim(), out var network))
        {
            return false;
        }
        normalized = network.ToString();
        return true;
    }

    private static bool TryResolveInputPath(string? value, string manifestDirectory, out string fullPath)
    {
        fullPath = string.Empty;
        if (string.IsNullOrWhiteSpace(value) || Path.IsPathRooted(value))
        {
            return false;
        }

        var relative = value.Replace('\\', Path.DirectorySeparatorChar);
        var segments = relative.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0 || segments.Any(s => s is "." or ".."))
        {
            return false;
        }

        if (!AllowedExtensions.Contains(Path.GetExtension(segments[^1])))
        {
            return false;
        }

        var candidate = Path.GetFullPath(Path.Combine(manifestDirectory, Path.Combine(segments)));
        if (!candidate.StartsWith(Path.GetFullPath(manifestDirectory) + Path.DirectorySeparatorChar,
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        if (!File.Exists(candidate))
        {
            return false;
        }

        fullPath = candidate;
        return true;
    }
}
