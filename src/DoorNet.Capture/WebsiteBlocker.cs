using System.Diagnostics;
using System.Globalization;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;

namespace DoorNet.Capture;

/// <summary>One blocklist category that can be written to the hosts file.</summary>
public sealed record BlockerCategory(string Id, string Title, string Detail, string Url);

/// <summary>Result of reading or changing the website blocker.</summary>
public sealed record BlockerStatus(
    bool IsEnabled,
    int DomainCount,
    DateTimeOffset? Updated,
    string Source,
    string? Note,
    IReadOnlyList<string> Categories);

/// <summary>
/// Toggleable website blocker backed by curated hosts lists. Windows Firewall cannot filter by
/// domain, so this adds a clearly marked section to the system hosts file and removes it again
/// when turned off. Requires administrator rights.
/// </summary>
public static class WebsiteBlocker
{
    public const string SourceName = "StevenBlack/hosts";

    /// <summary>Categories offered in the UI, in the order they are listed.</summary>
    public static IReadOnlyList<BlockerCategory> Categories { get; } =
    [
        new("ads", "Ads, trackers & malware",
            "Adware, malware and phishing hostnames from the unified base list. The largest list.",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
        new("porn", "Adult content",
            "Porn and adult video sites.",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts"),
        new("gambling", "Gambling",
            "Betting, casino and lottery sites.",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts"),
        new("fakenews", "Fake news",
            "Sites the list curators flag as fake news.",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-only/hosts"),
        new("social", "Social media",
            "Social networks and their content delivery hosts.",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts"),
    ];

    /// <summary>Used until the user picks something else.</summary>
    public const string DefaultCategory = "porn";

    private const string BeginMarker = "# >>> DoorNet website blocklist >>>";
    private const string EndMarker = "# <<< DoorNet website blocklist <<<";

    // Older builds wrote an adult-only list under these markers.
    private const string LegacyBeginMarker = "# >>> DoorNet adult blocklist >>>";
    private const string LegacyEndMarker = "# <<< DoorNet adult blocklist <<<";

    private const string CategoriesPrefix = "# categories: ";

    /// <summary>
    /// The hosts file is scanned by antivirus right after every write and the DNS Client
    /// service keeps a handle on it, so writes regularly hit a brief sharing violation.
    /// </summary>
    private const int WriteAttempts = 12;

    /// <summary>Test hook: shortens the backoff between retries.</summary>
    internal static Func<int, int> RetryDelay { get; set; } = attempt => Math.Min(1000, 60 * attempt);

    private static readonly HttpClient Http = CreateClient();

    private static readonly string DefaultHostsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System),
        "drivers",
        "etc",
        "hosts");

    private static readonly string CacheFolder = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "DoorNet");

    private static readonly string DefaultBackupPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "DoorNet",
        "hosts.backup");

    /// <summary>Test hook: points the blocker at a scratch file instead of the system hosts file.</summary>
    private static string? _hostsPathOverride;

    private static string HostsPath => _hostsPathOverride ?? DefaultHostsPath;

    private static string TempPath => HostsPath + ".doornet.tmp";

    private static string BackupPath => _hostsPathOverride is { } overridden ? overridden + ".backup" : DefaultBackupPath;

    internal static void UseHostsPathForTests(string? path)
    {
        _hostsPathOverride = path;
        InvalidateBlockedDomainsCache();
    }

    private static Mutex? _hostsMutex;

    // Parsing a 2 MB hosts file is repeated at startup and whenever the alert list refreshes.
    // Cache the blocked-domain set until the file's path, length or write time changes.
    private static string? _blockedDomainsCachePath;
    private static DateTime _blockedDomainsCacheWriteUtc;
    private static long _blockedDomainsCacheLength;
    private static IReadOnlyCollection<string>? _blockedDomainsCache;

    public static bool IsElevated => Environment.IsPrivilegedProcess;

    /// <summary>Category ids, de-duplicated and limited to categories this build knows.</summary>
    public static IReadOnlyList<string> NormalizeCategories(IEnumerable<string>? ids)
    {
        var wanted = new HashSet<string>(
            (ids ?? []).Where(id => !string.IsNullOrWhiteSpace(id)),
            StringComparer.OrdinalIgnoreCase);

        var known = Categories
            .Where(category => wanted.Contains(category.Id))
            .Select(category => category.Id)
            .ToArray();

        return known.Length > 0 ? known : [DefaultCategory];
    }

    public static BlockerStatus GetStatus()
    {
        try
        {
            if (!File.Exists(HostsPath))
                return Off("The hosts file was not found.");

            var lines = ReadHostsLines();
            var start = Array.FindIndex(lines, IsBeginMarker);
            if (start < 0)
                return Off();

            var end = Array.FindIndex(lines, start, IsEndMarker);
            if (end <= start)
                return Off();

            var count = 0;
            var categories = new List<string>();

            for (var i = start + 1; i < end; i++)
            {
                var line = lines[i].Trim();

                if (line.StartsWith(CategoriesPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    categories.AddRange(line[CategoriesPrefix.Length..]
                        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    continue;
                }

                if (line.StartsWith("0.0.0.0 ", StringComparison.Ordinal))
                    count++;
            }

            // A section written before categories existed only ever blocked adult sites.
            if (categories.Count == 0)
                categories.Add(DefaultCategory);

            return new BlockerStatus(true, count, LastUpdated(), SourceName, null, categories);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Off(ex.Message);
        }
    }

    /// <summary>
    /// Domains currently written to the hosts file. Used by the Alerts tab to recognise a
    /// blocked-site attempt; returns an empty set when the blocker is off.
    /// </summary>
    public static IReadOnlyCollection<string> GetBlockedDomains()
    {
        try
        {
            if (!File.Exists(HostsPath))
            {
                InvalidateBlockedDomainsCache();
                return [];
            }

            var info = new FileInfo(HostsPath);
            if (_blockedDomainsCache is not null
                && string.Equals(_blockedDomainsCachePath, info.FullName, StringComparison.OrdinalIgnoreCase)
                && _blockedDomainsCacheWriteUtc == info.LastWriteTimeUtc
                && _blockedDomainsCacheLength == info.Length)
            {
                return _blockedDomainsCache;
            }

            var lines = ReadHostsLines();
            var start = Array.FindIndex(lines, IsBeginMarker);
            if (start < 0)
                return [];

            var end = Array.FindIndex(lines, start, IsEndMarker);
            if (end <= start)
                return [];

            var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (var i = start + 1; i < end; i++)
            {
                var parts = lines[i].Trim().Split(' ', '\t', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2 && parts[0] == "0.0.0.0")
                    domains.Add(parts[1]);
            }

            _blockedDomainsCache = domains;
            _blockedDomainsCachePath = info.FullName;
            _blockedDomainsCacheWriteUtc = info.LastWriteTimeUtc;
            _blockedDomainsCacheLength = info.Length;

            return domains;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    public static async Task<BlockerStatus> SetEnabledAsync(
        bool enabled,
        IReadOnlyList<string>? categoryIds = null,
        bool refresh = false,
        IReadOnlyList<string>? allowedDomains = null,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (!IsElevated)
        {
            return GetStatus() with
            {
                Note = "Administrator rights are required to edit the Windows hosts file. Restart DoorNet elevated."
            };
        }

        var selected = NormalizeCategories(categoryIds);
        var allowed = NormalizeAllowed(allowedDomains);

        try
        {
            if (!enabled)
            {
                progress?.Report("Removing the website blocklist…");
                var removed = WithHostsLock(RemoveSection);
                if (removed)
                    FlushDns();

                return GetStatus() with
                {
                    Note = removed ? "Blocker turned off." : "The blocker was already off; the hosts file was left untouched."
                };
            }

            progress?.Report(refresh
                ? "Downloading the selected blocklists…"
                : "Loading the selected blocklists from the local cache…");

            var (domains, failed) = await LoadDomainsAsync(selected, refresh, allowed, progress, cancellationToken)
                .ConfigureAwait(false);

            if (domains.Count == 0)
                return GetStatus() with { Note = "The blocklists were empty; nothing was changed." };

            progress?.Report($"Writing {domains.Count:N0} domains to the hosts file…");
            var changed = WithHostsLock(() => WriteSection(domains, selected));

            // Only flush when the file really changed: a flush empties the resolver cache and
            // makes the DNS Client re-resolve everything, which is what shows up as CPU load.
            if (changed)
                FlushDns();

            var note = changed
                ? $"Blocker turned on: {domains.Count:N0} domains from {DescribeCategories(selected)}."
                : $"Blocker is already up to date with {domains.Count:N0} domains; the hosts file was left untouched.";

            if (failed.Count > 0)
                note += $" Could not download {string.Join(", ", failed)}; the rest was applied.";

            // Report what was just written instead of re-reading and re-parsing the hosts file.
            return new BlockerStatus(true, domains.Count, LastUpdated(), SourceName, note, selected);
        }
        catch (Exception ex) when (IsFileBusy(ex))
        {
            return GetStatus() with
            {
                Note = $"The hosts file ({HostsPath}) is locked by another program, usually antivirus scanning it. "
                     + $"DoorNet retried {WriteAttempts} times; please try again in a moment."
            };
        }
        catch (UnauthorizedAccessException)
        {
            return GetStatus() with
            {
                Note = $"Windows refused access to {HostsPath}. Check that DoorNet is running as administrator and "
                     + "that antivirus controlled-folder protection is not blocking the file, then try again."
            };
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException
            or TaskCanceledException or InvalidOperationException)
        {
            return GetStatus() with { Note = $"Blocker could not be changed: {ex.Message}" };
        }
    }

    /// <summary>
    /// Removes DoorNet's hosts-file section (current and legacy markers) and flushes DNS.
    /// Used by the full reset action; the rest of the hosts file is left untouched.
    /// </summary>
    public static (bool Changed, string Message) ResetHosts()
    {
        if (!IsElevated)
        {
            return (false,
                "Administrator rights are required to edit the Windows hosts file. Restart DoorNet elevated.");
        }

        try
        {
            var removed = WithHostsLock(RemoveSection);

            if (!removed)
                return (false, "No DoorNet section was present; the hosts file was left untouched.");

            FlushDns();
            return (true, "Removed the DoorNet section from the hosts file and flushed the DNS cache.");
        }
        catch (Exception ex) when (IsFileBusy(ex))
        {
            return (false,
                $"The hosts file is locked by another program. DoorNet retried {WriteAttempts} times; try again in a moment.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (false, $"Could not update the hosts file: {ex.Message}");
        }
    }

    /// <summary>Parses hosts-format and plain-domain lists; public for unit tests.</summary>
    public static IReadOnlyList<string> ParseDomains(string text)
    {
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var remaining = text.AsSpan();

        // Span slicing instead of Split: the lists are multi-megabyte and this runs on every
        // toggle, so avoiding a string per line is worth the extra verbosity.
        while (!remaining.IsEmpty)
        {
            var newline = remaining.IndexOf('\n');
            ReadOnlySpan<char> line = newline < 0 ? remaining : remaining[..newline];
            remaining = newline < 0 ? default : remaining[(newline + 1)..];

            line = line.Trim();
            if (line.IsEmpty || line[0] == '#')
                continue;

            var comment = line.IndexOf('#');
            if (comment >= 0)
                line = line[..comment].TrimEnd();

            var separator = line.IndexOfAny(' ', '\t');
            ReadOnlySpan<char> address = separator < 0 ? line : line[..separator];
            ReadOnlySpan<char> domain = default;

            if (separator >= 0)
            {
                var rest = line[(separator + 1)..].TrimStart();
                var second = rest.IndexOfAny(' ', '\t');
                domain = second < 0 ? rest : rest[..second];
            }

            if (address.SequenceEqual("0.0.0.0") || address.SequenceEqual("127.0.0.1")
                || address.SequenceEqual("::1") || address.SequenceEqual("::"))
            {
                if (domain.IsEmpty)
                    continue;
            }
            else if (address.Contains('/') || address.Contains(':'))
            {
                continue;
            }
            else
            {
                // A plain domain list has one column per line.
                domain = address;
            }

            if (domain.StartsWith("*.", StringComparison.Ordinal))
                domain = domain[2..];

            domain = domain.TrimEnd('.');
            if (domain.IsEmpty)
                continue;

            var name = new string(domain);
            if (HasUpper(name))
                name = name.ToLowerInvariant();

            if (name is "localhost" or "localhost.localdomain" or "local" or "0.0.0.0"
                || name.Contains('/')
                || name.Contains(' ')
                || !name.Contains('.'))
            {
                continue;
            }

            domains.Add(name);
        }

        return domains.OrderBy(domain => domain, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    /// <summary>
    /// Reduces whatever the user typed to a bare domain: no scheme, port, path or wildcard.
    /// </summary>
    public static string? NormalizeDomain(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return null;

        var value = input.Trim();

        var scheme = value.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0)
            value = value[(scheme + 3)..];

        var cut = value.IndexOfAny(['/', '?', '#', ' ']);
        if (cut >= 0)
            value = value[..cut];

        var at = value.IndexOf('@');
        if (at >= 0)
            value = value[(at + 1)..];

        var colon = value.IndexOf(':');
        if (colon >= 0)
            value = value[..colon];

        value = value.Trim().Trim('.', '*').ToLowerInvariant();

        return value.Length == 0 || !value.Contains('.') ? null : value;
    }

    /// <summary>True when the domain, or a parent of it, is on the user's allow list.</summary>
    public static bool IsAllowed(string domain, IReadOnlyList<string> allowedDomains)
    {
        foreach (var allowed in allowedDomains)
        {
            if (allowed.Length == 0)
                continue;

            if (domain.Equals(allowed, StringComparison.OrdinalIgnoreCase))
                return true;

            if (domain.Length > allowed.Length + 1
                && domain.EndsWith(allowed, StringComparison.OrdinalIgnoreCase)
                && domain[domain.Length - allowed.Length - 1] == '.')
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasUpper(string value)
    {
        foreach (var character in value)
        {
            if (char.IsUpper(character))
                return true;
        }

        return false;
    }

    private static BlockerStatus Off(string? note = null) =>
        new(false, 0, null, SourceName, note, []);

    private static bool IsBeginMarker(string line) =>
        line.Contains(BeginMarker, StringComparison.Ordinal)
        || line.Contains(LegacyBeginMarker, StringComparison.Ordinal);

    private static bool IsEndMarker(string line) =>
        line.Contains(EndMarker, StringComparison.Ordinal)
        || line.Contains(LegacyEndMarker, StringComparison.Ordinal);

    private static string DescribeCategories(IReadOnlyList<string> ids) =>
        string.Join(", ", Categories
            .Where(category => ids.Contains(category.Id, StringComparer.OrdinalIgnoreCase))
            .Select(category => category.Title));

    private static string CachePathFor(string categoryId) =>
        Path.Combine(CacheFolder, $"blocklist-{categoryId}.hosts");

    private static IReadOnlyList<string> NormalizeAllowed(IReadOnlyList<string>? allowedDomains)
    {
        if (allowedDomains is null or { Count: 0 })
            return [];

        var normalized = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in allowedDomains)
        {
            if (NormalizeDomain(entry) is { } domain)
                normalized.Add(domain);
        }

        return normalized.Count == 0 ? [] : normalized.ToArray();
    }

    /// <summary>
    /// Loads every selected category — from the local cache unless a refresh was asked for —
    /// and unions the domains, minus anything on the allow list.
    /// </summary>
    private static async Task<(IReadOnlyList<string> Domains, List<string> Failed)> LoadDomainsAsync(
        IReadOnlyList<string> categoryIds,
        bool refresh,
        IReadOnlyList<string> allowedDomains,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        MigrateLegacyCache();

        var chosen = Categories
            .Where(category => categoryIds.Contains(category.Id, StringComparer.OrdinalIgnoreCase))
            .ToArray();

        var results = await Task.WhenAll(
            chosen.Select(category => LoadCategoryAsync(category, refresh, progress, cancellationToken)))
            .ConfigureAwait(false);

        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var failed = new List<string>();

        foreach (var result in results)
        {
            if (result.Failed)
            {
                failed.Add(result.Title);
                continue;
            }

            foreach (var domain in result.Domains)
            {
                if (!IsAllowed(domain, allowedDomains))
                    domains.Add(domain);
            }
        }

        if (domains.Count == 0 && failed.Count > 0)
            throw new HttpRequestException($"no category could be downloaded ({string.Join(", ", failed)})");

        return (domains.OrderBy(domain => domain, StringComparer.OrdinalIgnoreCase).ToArray(), failed);
    }

    /// <summary>
    /// Reads one category from the cache, downloading only when the cache is missing or a
    /// refresh was requested. This is what keeps switching categories instant.
    /// </summary>
    private static async Task<(string Title, IReadOnlyList<string> Domains, bool Failed)> LoadCategoryAsync(
        BlockerCategory category,
        bool refresh,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var cachePath = CachePathFor(category.Id);

        if (!refresh && File.Exists(cachePath))
        {
            try
            {
                var cached = await File.ReadAllTextAsync(cachePath, cancellationToken).ConfigureAwait(false);
                return (category.Title, ParseDomains(cached), false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Fall through and download instead.
            }
        }

        try
        {
            using var response = await Http.GetAsync(category.Url, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

            await WriteCacheAsync(cachePath, text, cancellationToken).ConfigureAwait(false);
            return (category.Title, ParseDomains(text), false);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            if (cancellationToken.IsCancellationRequested)
                throw;

            if (!File.Exists(cachePath))
            {
                progress?.Report($"{category.Title}: download failed and no cached copy exists.");
                return (category.Title, [], true);
            }

            progress?.Report($"{category.Title}: download failed, using the cached list.");
            var cached = await File.ReadAllTextAsync(cachePath, cancellationToken).ConfigureAwait(false);
            return (category.Title, ParseDomains(cached), false);
        }
    }

    private static async Task WriteCacheAsync(string path, string text, CancellationToken cancellationToken)
    {
        try
        {
            Directory.CreateDirectory(CacheFolder);
            await File.WriteAllTextAsync(path, text, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The download itself succeeded; a stale cache is not worth failing the toggle for.
        }
    }

    /// <summary>Adopts the adult-only cache written by earlier builds.</summary>
    private static void MigrateLegacyCache()
    {
        try
        {
            var legacy = Path.Combine(CacheFolder, "adult-blocklist.hosts");
            var target = CachePathFor(DefaultCategory);

            if (File.Exists(legacy) && !File.Exists(target))
                File.Move(legacy, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>
    /// Adds the marked section and returns <c>false</c> when the file already has exactly
    /// that content. Skipping identical writes matters here: each write makes the DNS Client
    /// re-parse a multi-megabyte hosts file and makes antivirus rescan it.
    /// </summary>
    internal static bool WriteSection(IReadOnlyList<string> domains, IReadOnlyList<string> categoryIds)
    {
        var existing = File.Exists(HostsPath) ? ReadHostsLines().ToList() : [];

        var desired = new List<string>(existing);
        RemoveSection(desired);

        if (desired.Count > 0 && desired[^1].Trim().Length > 0)
            desired.Add(string.Empty);

        desired.Add($"{BeginMarker} {domains.Count.ToString("N0", CultureInfo.InvariantCulture)} domains");
        desired.Add(CategoriesPrefix + string.Join(", ", categoryIds));
        foreach (var domain in domains)
            desired.Add("0.0.0.0 " + domain);
        desired.Add(EndMarker);

        if (existing.SequenceEqual(desired, StringComparer.Ordinal))
            return false;

        WriteHostsLines(desired);
        return true;
    }

    /// <summary>Removes the marked section; returns <c>false</c> when it was not present.</summary>
    internal static bool RemoveSection()
    {
        if (!File.Exists(HostsPath))
            return false;

        var lines = ReadHostsLines().ToList();
        if (!RemoveSection(lines))
            return false;

        WriteHostsLines(lines);
        return true;
    }

    private static bool RemoveSection(List<string> lines)
    {
        var start = lines.FindIndex(IsBeginMarker);
        if (start < 0)
            return false;

        var end = lines.FindIndex(start, IsEndMarker);
        if (end < start)
            end = lines.Count - 1;

        lines.RemoveRange(start, end - start + 1);

        while (lines.Count > 0 && lines[^1].Trim().Length == 0)
            lines.RemoveAt(lines.Count - 1);

        return true;
    }

    /// <summary>Reads the hosts file without blocking other readers or writers.</summary>
    private static string[] ReadHostsLines()
    {
        using var stream = new FileStream(
            HostsPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

        var lines = new List<string>();
        while (reader.ReadLine() is { } line)
            lines.Add(line);

        return lines.ToArray();
    }

    /// <summary>
    /// Replaces the file through a temporary copy so a failed attempt can never leave a
    /// half-written hosts file behind, retrying while antivirus or the DNS Client holds it.
    /// If the rename keeps being refused, the existing file is rewritten in place instead.
    /// </summary>
    private static void WriteHostsLines(IReadOnlyList<string> lines)
    {
        InvalidateBlockedDomainsCache();
        EnsureBackup();
        DeleteStaleTemp();

        var encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

        try
        {
            RetryHostsIo(() => File.WriteAllLines(TempPath, lines, encoding));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Even staging a copy was refused; the file itself is still writable, so edit it.
            WriteInPlace(lines, encoding);
            return;
        }

        if (!File.Exists(HostsPath))
        {
            RetryHostsIo(() => File.Move(TempPath, HostsPath));
            return;
        }

        if (TrySwapStagedFile())
            return;

        WriteInPlace(lines, encoding);
        DeleteStaleTemp();
    }

    /// <summary>
    /// Renames the staged copy over the hosts file. ReplaceFile and MoveFileEx report a
    /// destination that antivirus currently has open as ERROR_ACCESS_DENIED rather than a
    /// sharing violation, so access-denied is retried here as well.
    /// </summary>
    private static bool TrySwapStagedFile()
    {
        for (var attempt = 1; attempt <= WriteAttempts; attempt++)
        {
            try
            {
                var attributes = File.GetAttributes(HostsPath);
                if (attributes.HasFlag(FileAttributes.ReadOnly))
                    File.SetAttributes(HostsPath, attributes & ~FileAttributes.ReadOnly);

                try
                {
                    File.Replace(TempPath, HostsPath, destinationBackupFileName: null, ignoreMetadataErrors: true);
                }
                catch (PlatformNotSupportedException)
                {
                    File.Move(TempPath, HostsPath, overwrite: true);
                }

                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt == WriteAttempts)
                    return false;

                Thread.Sleep(RetryDelay(attempt));
            }
        }

        return false;
    }

    /// <summary>
    /// Last resort: truncate and rewrite the file that is already there. Opening an existing
    /// file for writing needs less permission than renaming over it, so this still works while
    /// another process holds the file. The backup is restored if the write fails part way.
    /// </summary>
    private static void WriteInPlace(IReadOnlyList<string> lines, Encoding encoding)
    {
        try
        {
            RetryHostsIo(() =>
            {
                if (!File.Exists(HostsPath))
                {
                    File.WriteAllLines(HostsPath, lines, encoding);
                    return;
                }

                using var stream = new FileStream(
                    HostsPath,
                    FileMode.Truncate,
                    FileAccess.Write,
                    FileShare.ReadWrite | FileShare.Delete);
                using var writer = new StreamWriter(stream, encoding) { NewLine = Environment.NewLine };

                foreach (var line in lines)
                    writer.WriteLine(line);
            });
        }
        catch
        {
            RestoreBackup();
            throw;
        }
    }

    /// <summary>Removes a staged copy left behind by an interrupted run.</summary>
    private static void DeleteStaleTemp()
    {
        try
        {
            if (File.Exists(TempPath))
                File.Delete(TempPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static void RestoreBackup()
    {
        try
        {
            if (File.Exists(BackupPath))
                File.Copy(BackupPath, HostsPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static void RetryHostsIo(Action action)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                action();
                return;
            }
            catch (Exception ex) when (attempt < WriteAttempts && IsFileBusy(ex))
            {
                Thread.Sleep(RetryDelay(attempt));
            }
        }
    }

    private static bool IsFileBusy(Exception ex) =>
        ex is IOException && (ex.HResult & 0xFFFF) is 32 or 33;

    private static void InvalidateBlockedDomainsCache()
    {
        _blockedDomainsCache = null;
        _blockedDomainsCachePath = null;
        _blockedDomainsCacheWriteUtc = default;
        _blockedDomainsCacheLength = 0;
    }

    /// <summary>Serializes hosts-file edits between DoorNet instances.</summary>
    private static T WithHostsLock<T>(Func<T> action)
    {
        Mutex? mutex = null;
        try
        {
            mutex = _hostsMutex ??= new Mutex(false, @"Global\DoorNet.HostsFile");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or WaitHandleCannotBeOpenedException or IOException)
        {
            // Another user already owns the name; proceed without cross-instance locking.
        }

        var acquired = false;
        if (mutex is not null)
        {
            try
            {
                acquired = mutex.WaitOne(TimeSpan.FromSeconds(30));
            }
            catch (AbandonedMutexException)
            {
                acquired = true;
            }
        }

        try
        {
            return action();
        }
        finally
        {
            if (acquired)
                mutex!.ReleaseMutex();
        }
    }

    /// <summary>Keeps one copy of the pre-DoorNet hosts file so a bad edit can be rolled back.</summary>
    private static void EnsureBackup()
    {
        try
        {
            if (File.Exists(BackupPath) || !File.Exists(HostsPath))
                return;

            var directory = Path.GetDirectoryName(BackupPath);
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);

            File.Copy(HostsPath, BackupPath, overwrite: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A backup is a convenience for recovery; never block the requested change on it.
        }
    }

    private static DateTimeOffset? LastUpdated()
    {
        try
        {
            var newest = Directory.Exists(CacheFolder)
                ? Directory.EnumerateFiles(CacheFolder, "blocklist-*.hosts")
                    .Select(File.GetLastWriteTimeUtc)
                    .DefaultIfEmpty(DateTime.MinValue)
                    .Max()
                : DateTime.MinValue;

            if (newest != DateTime.MinValue)
                return new DateTimeOffset(newest, TimeSpan.Zero);

            if (File.Exists(HostsPath))
                return new DateTimeOffset(File.GetLastWriteTimeUtc(HostsPath), TimeSpan.Zero);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return null;
    }

    /// <summary>Flushes the resolver cache in-process; only spawns ipconfig if that is unavailable.</summary>
    private static void FlushDns()
    {
        try
        {
            if (DnsFlushResolverCache() != 0)
                return;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
        }

        try
        {
            using var process = Process.Start(new ProcessStartInfo("ipconfig", "/flushdns")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });

            process?.WaitForExit(4000);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
        }
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern int DnsFlushResolverCache();

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(40) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("DoorNet/0.1 (Windows; website blocker)");
        return client;
    }
}
