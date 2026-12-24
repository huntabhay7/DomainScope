using System.Text.Json;

namespace DomainScope.Core;

/// <summary>Appends metadata-only audit entries; raw rows and sensitive values never enter the log.</summary>
public static class AuditLog
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public static void Append(string outputDirectory, string runId, string @operator,
        string @event, string status, IReadOnlyList<string> reasons,
        IReadOnlyDictionary<string, int> counts, IReadOnlyDictionary<string, string>? sources = null)
    {
        Directory.CreateDirectory(outputDirectory);
        var entry = new
        {
            timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
            runId,
            @operator,
            @event,
            status,
            reasons,
            counts,
            sources = sources?.ToDictionary(pair => pair.Key, pair => Path.GetFileName(pair.Value))
        };
        var line = JsonSerializer.Serialize(entry, Options);
        File.AppendAllText(Path.Combine(outputDirectory, "audit.jsonl"), line + Environment.NewLine);
    }
}
