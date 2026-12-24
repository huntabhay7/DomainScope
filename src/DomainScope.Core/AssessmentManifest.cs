namespace DomainScope.Core;

/// <summary>Approved scope and input declarations for one offline assessment.</summary>
public sealed class AssessmentManifest
{
    public string AssessmentId { get; init; } = string.Empty;
    public string? Operator { get; init; }
    public List<string> ApprovedDomains { get; init; } = [];
    public List<string> CidrRanges { get; init; } = [];
    public Dictionary<string, string> InputFiles { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public int RetentionDays { get; init; }
}

public sealed class NormalizedScope
{
    public required string AssessmentId { get; init; }
    public required string Operator { get; init; }
    public required IReadOnlyList<string> ApprovedDomains { get; init; }
    public required IReadOnlyList<string> CidrRanges { get; init; }
    public required IReadOnlyDictionary<string, string> InputFiles { get; init; }
    public required int RetentionDays { get; init; }
}

public sealed class ValidationResult
{
    public NormalizedScope? Scope { get; init; }
    public IReadOnlyList<string> Errors { get; init; } = [];
    public bool IsValid => Scope is not null && Errors.Count == 0;
}
