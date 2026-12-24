using System.Globalization;

namespace DomainScope.Core;

/// <summary>Formats CSV fields and neutralizes spreadsheet formula prefixes.</summary>
public static class CsvField
{
    public static string Escape(string field)
    {
        var trimmed = field.AsSpan().TrimStart();
        var guard = (field.Length > 0 && field[0] is '\t' or '\r' or '\n') ||
            (trimmed.Length > 0 && trimmed[0] is '=' or '+' or '-' or '@');
        var quote = field.AsSpan().IndexOfAny(",'\"\r\n".AsSpan()) >= 0;
        if (!quote && !guard) return field;

        using var writer = new StringWriter(CultureInfo.InvariantCulture);
        writer.Write('"');
        if (guard) writer.Write('\'');
        foreach (var c in field)
        {
            if (c == '"') writer.Write('"');
            writer.Write(c);
        }
        writer.Write('"');
        return writer.ToString();
    }

    public static void Write(TextWriter writer, string field) => writer.Write(Escape(field));
}
