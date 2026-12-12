using System.Text;
using System.Text.Json;

namespace DoorNet.Capture;

/// <summary>
/// Firefox and its forks keep their own certificate store and ignore certificates that only
/// exist in Windows. <c>security.enterprise_roots.enabled</c> tells them to also trust roots
/// imported into Windows, which is what makes DoorNet's interception certificate work.
/// The preference is written to <c>user.js</c>, so it is reapplied on every start and a later
/// shutdown cannot overwrite it.
/// </summary>
public static class FirefoxTrust
{
    private const string PrefName = "security.enterprise_roots.enabled";
    private const string PrefLine = "user_pref(\"security.enterprise_roots.enabled\", true);";

    private static readonly (string Name, string[] Folders)[] KnownBrowsers =
    [
        ("Firefox", ["Mozilla\\Firefox"]),
        ("LibreWolf", ["LibreWolf"]),
        ("Waterfox", ["Waterfox"]),
        ("Zen", ["zen", "Zen"]),
        ("Floorp", ["Floorp"]),
        ("Mullvad Browser", ["MullvadBrowser"])
    ];

    private static readonly string[] ProcessNames =
    [
        "firefox", "librewolf", "waterfox", "zen", "floorp", "mullvad-browser", "mullvadbrowser"
    ];

    private static readonly string StatePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "DoorNet",
        "firefox-cert-state.json");

    /// <summary>
    /// Enables Windows enterprise roots in every Firefox-family profile that can be found.
    /// Safe to call repeatedly; the preference line is replaced, not duplicated.
    /// </summary>
    public static FirefoxTrustResult Configure()
    {
        var browsers = FindBrowsers();
        var profiles = browsers
            .SelectMany(browser => browser.Profiles)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var browserStart = EarliestBrowserStart();
        var state = ReadState();
        if (profiles.Count == 0)
            return new FirefoxTrustResult(0, 0, 0, browserStart is not null, "No Firefox-family profiles found.");

        var configured = 0;
        var already = 0;
        var failed = 0;

        foreach (var profile in profiles)
        {
            try
            {
                var path = Path.Combine(profile, "user.js");
                var existing = File.Exists(path) ? File.ReadAllText(path) : string.Empty;
                var kept = RemovePreferenceLines(existing);
                var updated = kept.Length == 0
                    ? PrefLine + Environment.NewLine
                    : kept.TrimEnd() + Environment.NewLine + PrefLine + Environment.NewLine;

                if (string.Equals(existing, updated, StringComparison.Ordinal))
                {
                    already++;
                }
                else
                {
                    File.WriteAllText(path, updated, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                    configured++;
                }
            }
            catch (Exception)
            {
                failed++;
            }
        }

        var detectedBrowsers = browsers.Count(browser => browser.Profiles.Count > 0);
        var summary = failed > 0
            ? $"Browser trust updated for {configured + already} profile(s) in {detectedBrowsers} browser(s), {failed} could not be written."
            : $"Browser trust configured for {configured + already} profile(s) in {detectedBrowsers} browser(s).";

        if (NeedsRestart(profiles, browserStart, state))
            summary += " Restart the browser to apply it.";

        return new FirefoxTrustResult(configured, already, failed, browserStart is not null, summary);
    }

    /// <summary>
    /// Removes DoorNet's enterprise-roots preference from every detected Firefox-family
    /// profile. Used by the reset action; returns the number of user.js files changed.
    /// </summary>
    public static int RemoveConfiguration()
    {
        var profiles = FindBrowsers()
            .SelectMany(browser => browser.Profiles)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var changed = 0;

        foreach (var profile in profiles)
        {
            try
            {
                var path = Path.Combine(profile, "user.js");
                if (!File.Exists(path))
                    continue;

                var existing = File.ReadAllText(path);
                var updated = RemovePreferenceLines(existing);

                if (string.Equals(existing, updated, StringComparison.Ordinal))
                    continue;

                File.WriteAllText(path, updated, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                changed++;
            }
            catch (Exception)
            {
                // A locked profile is skipped; the certificate is still removed from Windows.
            }
        }

        return changed;
    }

    /// <summary>
    /// Recomputes the browser trust hint without changing any files. The inspector calls this
    /// while capture is running so the "restart browser" note disappears after a restart.
    /// </summary>
    public static string DescribeStatus()
    {
        var browser = DescribeBrowsers();
        var profiles = FindBrowsers()
            .SelectMany(item => item.Profiles)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (profiles.Count == 0)
            return browser;

        return NeedsRestart(profiles, EarliestBrowserStart(), ReadState())
            ? browser + " Restart the browser to apply it."
            : browser;
    }

    /// <summary>Human-readable list of detected Firefox-family browsers and their profile counts.</summary>
    public static string DescribeBrowsers()
    {
        var browsers = FindBrowsers()
            .Where(browser => browser.Profiles.Count > 0)
            .ToList();

        if (browsers.Count == 0)
            return "No Firefox-family profiles found.";

        return string.Join(" · ", browsers.Select(browser =>
            $"{browser.Name}: {browser.Profiles.Count} profile(s)"));
    }

    /// <summary>True when a Firefox-family browser is running.</summary>
    public static bool IsFirefoxRunning() => EarliestBrowserStart() is not null;

    private static bool NeedsRestart(
        IReadOnlyList<string> profiles,
        DateTime? browserStart,
        CertificateState state)
    {
        if (browserStart is not { } start)
            return false;

        var startUtc = start.ToUniversalTime();
        foreach (var profile in profiles)
        {
            try
            {
                // user.js is only read when the browser starts.
                if (File.GetLastWriteTimeUtc(Path.Combine(profile, "user.js")) > startUtc)
                    return true;
            }
            catch (Exception)
            {
            }
        }

        // Firefox imports the Windows root store once at startup. The certificate must have been
        // installed before that moment; a removal after startup does not matter because the
        // browser already has it for this session.
        return !(state.InstalledAt is { } installed &&
                 installed.UtcDateTime < startUtc &&
                 (state.RemovedAt is not { } removed ||
                  removed.UtcDateTime < installed.UtcDateTime ||
                  removed.UtcDateTime > startUtc));
    }

    /// <summary>Records that the interception certificate is currently trusted in the Windows store.</summary>
    public static void MarkCertificateInstalled(string thumbprint)
    {
        try
        {
            var state = ReadState();
            // Keep the first install time for the same certificate. Re-adding the same root after
            // a Stop does not make a running browser forget it.
            var installedAt = string.Equals(state.InstalledThumbprint, thumbprint, StringComparison.OrdinalIgnoreCase)
                              && state.InstalledAt is { } existing
                ? existing
                : DateTimeOffset.UtcNow;

            WriteState(new CertificateState(installedAt, thumbprint, state.RemovedAt));
        }
        catch (Exception)
        {
        }
    }

    /// <summary>Records that the interception certificate was removed from the Windows store.</summary>
    public static void MarkCertificateRemoved()
    {
        try
        {
            var state = ReadState();
            WriteState(state with { RemovedAt = DateTimeOffset.UtcNow });
        }
        catch (Exception)
        {
        }
    }

    private static void WriteState(CertificateState state)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(StatePath)!);
            File.WriteAllText(StatePath, JsonSerializer.Serialize(state));
        }
        catch (Exception)
        {
        }
    }

    private static CertificateState ReadState()
    {
        try
        {
            if (File.Exists(StatePath))
            {
                var state = JsonSerializer.Deserialize<CertificateState>(File.ReadAllText(StatePath));
                if (state is not null)
                    return state;
            }
        }
        catch (Exception)
        {
        }

        return new CertificateState(null, null, null);
    }

    private sealed record CertificateState(
        DateTimeOffset? InstalledAt,
        string? InstalledThumbprint,
        DateTimeOffset? RemovedAt);

    private static DateTime? EarliestBrowserStart()
    {
        DateTime? earliest = null;

        foreach (var name in ProcessNames)
        {
            try
            {
                foreach (var process in System.Diagnostics.Process.GetProcessesByName(name))
                {
                    try
                    {
                        var start = process.StartTime;
                        if (earliest is null || start < earliest)
                            earliest = start;
                    }
                    catch (Exception)
                    {
                        // Access denied for another user's process; the remaining processes still
                        // tell us whether a browser is running.
                    }
                    finally
                    {
                        process.Dispose();
                    }
                }
            }
            catch (Exception)
            {
            }
        }

        return earliest;
    }

    private static IReadOnlyList<BrowserProfiles> FindBrowsers()
    {
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var browsers = new List<BrowserProfiles>();

        foreach (var (name, folders) in KnownBrowsers)
        {
            var profiles = new List<string>();
            foreach (var folder in folders)
                profiles.AddRange(ReadProfiles(Path.Combine(appData, folder)));

            browsers.Add(new BrowserProfiles(
                name,
                profiles
                    .Select(Path.GetFullPath)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList()));
        }

        return browsers;
    }

    /// <summary>Profile directories from the standard Profiles folder plus profiles.ini paths.</summary>
    private static IReadOnlyList<string> ReadProfiles(string root)
    {
        var profiles = new List<string>();

        try
        {
            var profilesDirectory = Path.Combine(root, "Profiles");
            if (Directory.Exists(profilesDirectory))
            {
                foreach (var directory in Directory.EnumerateDirectories(profilesDirectory))
                    profiles.Add(directory);
            }
        }
        catch (Exception)
        {
        }

        try
        {
            var ini = Path.Combine(root, "profiles.ini");
            if (File.Exists(ini))
            {
                foreach (var line in File.ReadAllLines(ini))
                {
                    var trimmed = line.Trim();
                    if (!trimmed.StartsWith("Path=", StringComparison.OrdinalIgnoreCase))
                        continue;

                    var value = trimmed["Path=".Length..].Trim();
                    if (value.Length == 0)
                        continue;

                    var full = Path.IsPathRooted(value)
                        ? value
                        : Path.GetFullPath(Path.Combine(root, value.Replace('/', Path.DirectorySeparatorChar)));

                    if (Directory.Exists(full))
                        profiles.Add(full);
                }
            }
        }
        catch (Exception)
        {
        }

        return profiles;
    }

    private static string RemovePreferenceLines(string text)
    {
        if (text.Length == 0)
            return text;

        var builder = new StringBuilder(text.Length);
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } line)
        {
            if (line.Contains(PrefName, StringComparison.OrdinalIgnoreCase))
                continue;
            builder.AppendLine(line);
        }

        return builder.ToString();
    }

    private sealed record BrowserProfiles(string Name, IReadOnlyList<string> Profiles);
}

/// <summary>Outcome of configuring Firefox-family browsers to trust the Windows certificate store.</summary>
public sealed record FirefoxTrustResult(
    int ConfiguredProfiles,
    int AlreadyConfiguredProfiles,
    int FailedProfiles,
    bool FirefoxRunning,
    string Summary);
