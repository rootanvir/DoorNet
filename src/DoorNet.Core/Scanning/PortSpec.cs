using System.Globalization;

namespace DoorNet.Core.Scanning;

/// <summary>
/// Parses the text typed in the port-scan field. Accepts presets ("common", "web", "remote"),
/// comma/space/semicolon lists ("22, 80, 443") and ranges ("1-1024", "8000-8100").
/// </summary>
public static class PortSpec
{
    public const int MinPort = 1;
    public const int MaxPort = 65535;

    /// <summary>The everyday services worth checking first; keeps the default scan quick.</summary>
    public static IReadOnlyList<int> Common { get; } =
    [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 515, 587, 631, 993, 995,
        1433, 1883, 2049, 3000, 3306, 3389, 5000, 5432, 5900, 5985, 5986, 6379,
        8000, 8008, 8009, 8060, 8080, 8443, 8888, 9100, 9200, 11211, 27017, 62078
    ];

    /// <summary>Web servers and the alternates appliances like to use.</summary>
    public static IReadOnlyList<int> Web { get; } = [80, 443, 8000, 8008, 8080, 8443, 8888];

    /// <summary>Shell, file sharing and remote desktop services.</summary>
    public static IReadOnlyList<int> Remote { get; } = [22, 23, 135, 139, 445, 3389, 5900, 5985, 5986];

    private static readonly Dictionary<string, IReadOnlyList<int>> Presets =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["common"] = Common,
            ["default"] = Common,
            ["quick"] = Common,
            ["web"] = Web,
            ["http"] = Web,
            ["remote"] = Remote,
            ["admin"] = Remote
        };

    /// <summary>
    /// Turns the field into a sorted, de-duplicated list. On failure <paramref name="error"/>
    /// carries a sentence suitable for the status line.
    /// </summary>
    public static bool TryParse(string? text, out IReadOnlyList<int> ports, out string error)
    {
        ports = Array.Empty<int>();
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(text))
        {
            error = "Enter a port, a range or one of the presets.";
            return false;
        }

        var trimmed = text.Trim();
        if (Presets.TryGetValue(trimmed, out var preset))
        {
            ports = preset;
            return true;
        }

        var tokens = trimmed.Split(
            [',', ';', ' ', '\t', '\r', '\n'],
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        var set = new SortedSet<int>();

        foreach (var token in tokens)
        {
            var dash = token.IndexOf('-');
            if (dash < 0)
            {
                if (!TryReadPort(token, out var port, out error))
                    return false;

                set.Add(port);
                continue;
            }

            if (!TryReadPort(token[..dash], out var start, out error)
                || !TryReadPort(token[(dash + 1)..], out var end, out error))
            {
                return false;
            }

            if (start > end)
            {
                error = $"Range {token} is reversed.";
                return false;
            }

            for (var port = start; port <= end; port++)
                set.Add(port);
        }

        if (set.Count == 0)
        {
            error = "Enter at least one port to scan.";
            return false;
        }

        ports = set.ToArray();
        return true;
    }

    private static bool TryReadPort(string token, out int port, out string error)
    {
        port = 0;
        error = string.Empty;

        if (!int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var value))
        {
            error = $"\"{token}\" is not a port number.";
            return false;
        }

        if (value is < MinPort or > MaxPort)
        {
            error = $"Port {value} is outside {MinPort}–{MaxPort}.";
            return false;
        }

        port = value;
        return true;
    }
}
