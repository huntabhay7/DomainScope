using System.Text.Json;

namespace DomainScope.Core;

public sealed class ManifestParseResult
{
    public AssessmentManifest? Manifest { get; init; }
    public IReadOnlyList<string> Errors { get; init; } = [];
    public bool IsValid => Manifest is not null && Errors.Count == 0;
}

/// <summary>Strictly reads an assessment manifest. Errors never echo manifest values.</summary>
public static class ManifestReader
{
    private static readonly HashSet<string> AllowedFields = new(StringComparer.Ordinal)
    {
        "assessmentId", "operator", "approvedDomains", "cidrRanges", "inputFiles", "retentionDays"
    };

    public static ManifestParseResult Load(string manifestPath)
    {
        if (!File.Exists(manifestPath))
        {
            return Fail("Manifest file not found.");
        }

        string text;
        try
        {
            text = File.ReadAllText(manifestPath);
        }
        catch (IOException)
        {
            return Fail("Manifest file could not be read.");
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(text, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow
            });
        }
        catch (JsonException)
        {
            return Fail("Manifest is not valid JSON.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Fail("Manifest root must be an object.");
            }

            var errors = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
            {
                if (!AllowedFields.Contains(property.Name))
                {
                    errors.Add("Unapproved manifest field rejected.");
                    continue;
                }
                if (!seen.Add(property.Name))
                {
                    errors.Add("Duplicate manifest field rejected.");
                }
            }
            if (errors.Count > 0)
            {
                return Fail(errors);
            }

            try
            {
                var manifest = JsonSerializer.Deserialize<AssessmentManifest>(text, new JsonSerializerOptions
                {
                    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                    PropertyNameCaseInsensitive = false,
                    AllowTrailingCommas = false,
                    ReadCommentHandling = JsonCommentHandling.Disallow
                });
                if (manifest is null)
                {
                    return Fail("Manifest is empty.");
                }
                return new ManifestParseResult { Manifest = manifest };
            }
            catch (JsonException)
            {
                return Fail("Manifest field type is invalid.");
            }
        }
    }

    private static ManifestParseResult Fail(string error) => new() { Errors = [error] };
    private static ManifestParseResult Fail(List<string> errors) => new() { Errors = errors };
}
