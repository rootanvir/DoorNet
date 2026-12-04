namespace DoorNet.Core.Threats;

/// <summary>
/// Matches a hostname against the flat domain set in the hosts-file blocklist. A blocked
/// parent domain also matches its subdomains, but "notexample.com" must not match
/// "example.com".
/// </summary>
public static class DomainMatcher
{
    public static bool Matches(string host, IReadOnlySet<string> domains)
    {
        if (string.IsNullOrWhiteSpace(host) || domains.Count == 0)
            return false;

        var value = host.Trim().TrimEnd('.').ToLowerInvariant();
        while (value.Length > 0)
        {
            if (domains.Contains(value))
                return true;

            var dot = value.IndexOf('.');
            if (dot < 0)
                return false;

            value = value[(dot + 1)..];
        }

        return false;
    }
}
