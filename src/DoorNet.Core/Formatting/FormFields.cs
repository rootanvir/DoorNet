using System.Net;
using System.Text;
using System.Text.Json;

namespace DoorNet.Core.Formatting;

/// <summary>One decoded request field.</summary>
public sealed record FormField(string Name, string Value, bool IsHidden);

/// <summary>
/// Turns URL-encoded and JSON request bodies into readable fields. Web login forms often put
/// large ASP.NET hidden fields first, which pushes the username and password out of view in a
/// raw body preview; <see cref="Summarize"/> keeps the useful fields first.
/// </summary>
public static class FormFields
{
    private static readonly string[] CredentialHints =
    [
        "user", "pass", "email", "token", "secret", "otp", "pin", "auth", "key"
    ];

    public static IReadOnlyList<FormField> Parse(string? body, string? contentType)
    {
        if (string.IsNullOrWhiteSpace(body))
            return [];

        if (IsJson(contentType, body))
            return ParseJson(body);

        if (IsForm(contentType) || LooksUrlEncoded(body))
            return ParseUrlEncoded(body);

        return [];
    }

    /// <summary>Short, credential-first summary for the request column.</summary>
    public static string Summarize(string? body, string? contentType, int maxFields = 8, int maxValueLength = 80)
    {
        var fields = Parse(body, contentType)
            .Where(field => !field.IsHidden)
            .ToList();

        if (fields.Count == 0)
            return string.Empty;

        var ordered = fields
            .OrderByDescending(field => CredentialScore(field.Name))
            .Take(maxFields);

        return string.Join(" · ", ordered.Select(field =>
            $"{field.Name}={Shorten(Flatten(field.Value), maxValueLength)}"));
    }

    /// <summary>
    /// Multi-line decoded view for the detail pane. Visible fields come first, credential fields
    /// before the rest; hidden ASP.NET fields are collapsed into one line.
    /// </summary>
    public static string FormatForDisplay(string? body, string? contentType)
    {
        var fields = Parse(body, contentType);
        if (fields.Count == 0)
            return string.Empty;

        var visible = fields
            .Where(field => !field.IsHidden)
            .OrderByDescending(field => CredentialScore(field.Name))
            .ToList();
        var hidden = fields.Where(field => field.IsHidden).ToList();

        var builder = new StringBuilder();
        foreach (var field in visible)
            builder.Append(field.Name).Append(" = ").AppendLine(Shorten(field.Value, 2000));

        if (hidden.Count > 0)
        {
            if (builder.Length > 0)
                builder.AppendLine();

            builder.Append("Hidden: ")
                .AppendLine(string.Join(", ", hidden.Select(field =>
                    $"{field.Name} ({field.Value.Length:N0} chars)")));
        }

        return builder.ToString().TrimEnd();
    }

    public static bool IsCredential(string name) => CredentialScore(name) > 0;

    private static int CredentialScore(string name)
    {
        if (name.Contains("pass", StringComparison.OrdinalIgnoreCase))
            return 4;
        if (name.Contains("user", StringComparison.OrdinalIgnoreCase)
            || name.Contains("email", StringComparison.OrdinalIgnoreCase))
            return 3;
        if (CredentialHints.Any(hint => name.Contains(hint, StringComparison.OrdinalIgnoreCase)))
            return 2;
        if (name.Contains("login", StringComparison.OrdinalIgnoreCase))
            return 1;
        return 0;
    }

    private static bool IsForm(string? contentType) =>
        contentType?.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) == true;

    private static bool IsJson(string? contentType, string body) =>
        contentType?.Contains("json", StringComparison.OrdinalIgnoreCase) == true
        || body.TrimStart().StartsWith('{')
        || body.TrimStart().StartsWith('[');

    private static bool LooksUrlEncoded(string body)
    {
        var trimmed = body.TrimStart();
        if (trimmed.StartsWith('<') || trimmed.StartsWith('{') || trimmed.StartsWith('['))
            return false;

        var equals = body.IndexOf('=');
        if (equals <= 0)
            return false;

        return body.Contains('&') || !body.Contains(' ');
    }

    private static IReadOnlyList<FormField> ParseUrlEncoded(string body)
    {
        var fields = new List<FormField>();

        foreach (var pair in body.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = pair.IndexOf('=');
            var rawName = separator >= 0 ? pair[..separator] : pair;
            var rawValue = separator >= 0 ? pair[(separator + 1)..] : string.Empty;

            var name = Decode(rawName);
            if (name.Length == 0)
                continue;

            fields.Add(new FormField(
                name,
                Decode(rawValue),
                name.StartsWith("__", StringComparison.Ordinal)));

            if (fields.Count >= 200)
                break;
        }

        return fields;
    }

    private static IReadOnlyList<FormField> ParseJson(string body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                return [];

            var fields = new List<FormField>();
            foreach (var property in document.RootElement.EnumerateObject())
            {
                var value = property.Value.ValueKind switch
                {
                    JsonValueKind.String => property.Value.GetString() ?? string.Empty,
                    JsonValueKind.Null => string.Empty,
                    _ => property.Value.GetRawText()
                };

                fields.Add(new FormField(property.Name, value, false));
                if (fields.Count >= 200)
                    break;
            }

            return fields;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static string Decode(string value)
    {
        if (value.Length == 0)
            return value;

        try
        {
            return WebUtility.UrlDecode(value.Replace('+', ' '));
        }
        catch (Exception)
        {
            return value;
        }
    }

    private static string Flatten(string value) =>
        value.Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ').Trim();

    private static string Shorten(string value, int max)
    {
        var flat = Flatten(value);
        return flat.Length <= max ? flat : flat[..max] + "…";
    }
}
