namespace DomainScope.Core;

/// <summary>Single entry point for both the CLI and the future WPF interface.</summary>
public static class AssessmentController
{
    public const int ExitOk = 0;
    public const int ExitInvalidScope = 2;
    public const int ExitUsage = 1;

    public static int Execute(string manifestPath, string outputDirectory,
        TextWriter stdout, TextWriter stderr)
    {
        var runId = DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssZ") + "-" +
                    Guid.NewGuid().ToString("N")[..8];
        var operatorName = SafeOperator(Environment.UserName);

        var parsed = ManifestReader.Load(manifestPath);
        if (!parsed.IsValid)
        {
            return Reject(parsed.Errors, outputDirectory, runId, operatorName, stderr);
        }

        var validated = ScopeValidator.Validate(parsed.Manifest!, Path.GetDirectoryName(
            Path.GetFullPath(manifestPath))!);
        if (!validated.IsValid)
        {
            return Reject(validated.Errors, outputDirectory, runId, operatorName, stderr);
        }

        var scope = validated.Scope!;
        var counts = new Dictionary<string, int>
        {
            ["approvedDomains"] = scope.ApprovedDomains.Count,
            ["cidrRanges"] = scope.CidrRanges.Count,
            ["inputFiles"] = scope.InputFiles.Count,
            ["acceptedRecords"] = 0,
            ["excludedRecords"] = 0,
            ["unresolvedRecords"] = 0,
            ["rejectedRows"] = 0
        };

        AuditLog.Append(outputDirectory, runId, scope.Operator, "run_started", "accepted",
            [], counts, scope.InputFiles);
        AuditLog.Append(outputDirectory, runId, scope.Operator, "run_completed", "foundation_only",
            [], counts, scope.InputFiles);

        stdout.WriteLine($"Run {runId}: scope accepted for {scope.AssessmentId}");
        stdout.WriteLine($"Approved domains: {counts["approvedDomains"]}, " +
                         $"CIDR ranges: {counts["cidrRanges"]}, inputs: {counts["inputFiles"]}");
        stdout.WriteLine($"Audit: {Path.Combine(outputDirectory, "audit.jsonl")}");
        return ExitOk;
    }

    private static int Reject(IReadOnlyList<string> reasons, string outputDirectory,
        string runId, string operatorName, TextWriter stderr)
    {
        try
        {
            AuditLog.Append(outputDirectory, runId, operatorName, "scope_rejected", "rejected",
                reasons, new Dictionary<string, int> { ["acceptedRecords"] = 0 });
        }
        catch (IOException)
        {
            // Audit is best-effort on rejection; never write assessment records.
        }

        foreach (var reason in reasons)
        {
            stderr.WriteLine(reason);
        }
        stderr.WriteLine("Assessment stopped before any records were written.");
        return ExitInvalidScope;
    }

    private static string SafeOperator(string value)
    {
        var cleaned = new string(value.Where(c => !char.IsControl(c) && c is not ('/' or '\\')).ToArray());
        return cleaned.Length is 0 or > 128 ? "unknown" : cleaned.Trim();
    }
}
