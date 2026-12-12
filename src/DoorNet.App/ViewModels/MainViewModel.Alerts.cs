using System.Collections.ObjectModel;
using System.IO;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Media;
using DoorNet.App.Collections;
using DoorNet.App.Platform;
using DoorNet.Capture;
using DoorNet.Core.Models;
using DoorNet.Core.Threats;

namespace DoorNet.App.ViewModels;

/// <summary>
/// Alerts that do not come from the URL scorer: the first internet connection of an
/// application, and the VirusTotal key controls in Settings.
/// </summary>
public sealed partial class MainViewModel
{
    /// <summary>
    /// Windows plumbing that opens sockets constantly; alerting on it would bury the list.
    /// Everything else, including browsers and installers, does raise an alert.
    /// </summary>
    private static readonly HashSet<string> SystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Idle", "Registry", "Memory Compression", "Secure System",
        "svchost", "lsass", "services", "wininit", "csrss", "smss", "smartscreen",
        "dwm", "fontdrvhost", "sihost", "ctfmon", "taskhostw", "dllhost", "RuntimeBroker",
        "MsMpEng", "NisSrv", "SecurityHealthService", "SecurityHealthSystray", "MpDefenderCoreService",
        "SearchApp", "SearchHost", "SearchIndexer", "SearchProtocolHost",
        "ShellExperienceHost", "StartMenuExperienceHost", "Widgets", "WidgetService",
        "TextInputHost", "ApplicationFrameHost", "LockApp", "UserOOBEBroker", "explorer",
        "DoorNet.App", "DoorNet"
    };

    private readonly Dictionary<string, AppAccessTrack> _appAccess = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _dismissedAppAlerts = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seenApps = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, BlockedSiteAttempt> _blockedAttempts = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _dismissedBlockedSites = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _blockedDomains = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _allowedApps = new(StringComparer.OrdinalIgnoreCase);
    private bool _appAccessAlertsEnabled = true;
    private bool _isApiKeyRevealed;

    public ObservableCollection<AppAccessAlertRow> AppAccessAlerts { get; } = [];
    public ObservableCollection<BlockedSiteAlertRow> BlockedSiteAlerts { get; } = [];
    public ObservableCollection<AlertEventRow> AlertEvents { get; } = [];
    public ObservableCollection<string> AllowedApps { get; } = [];

    public bool HasAlertEvents => AlertEvents.Count > 0;
    public bool HasAllowedApps => AllowedApps.Count > 0;

    public RelayCommand<object?> AlertAllowCommand { get; private set; } = null!;
    public RelayCommand<object?> AlertDismissCommand { get; private set; } = null!;
    public RelayCommand<object?> AlertCopyCommand { get; private set; } = null!;
    public RelayCommand<object?> RemoveAllowedAppCommand { get; private set; } = null!;
    public RelayCommand ToggleApiKeyRevealCommand { get; private set; } = null!;

    /// <summary>Alert on the first outbound connection of each application.</summary>
    public bool AppAccessAlertsEnabled
    {
        get => _appAccessAlertsEnabled;
        set
        {
            if (!SetProperty(ref _appAccessAlertsEnabled, value))
                return;

            var settings = SettingsStore.Load();
            settings.AppAccessAlerts = value;
            SettingsStore.Save(settings);

            RebuildAppAccessAlerts();
        }
    }

    // ---- VirusTotal key -------------------------------------------------------------------

    public bool HasApiKey => !string.IsNullOrWhiteSpace(_reputation.Key);

    public string VirusTotalStateText => HasApiKey ? "Configured" : "Not configured";

    public bool IsApiKeyRevealed => _isApiKeyRevealed;

    public string ApiKeyRevealText => _isApiKeyRevealed ? "Hide" : "Show";

    /// <summary>The saved key, masked to its last four characters until the user reveals it.</summary>
    public string ApiKeyDisplayText
    {
        get
        {
            var key = _reputation.Key;
            if (string.IsNullOrWhiteSpace(key))
                return string.Empty;

            if (_isApiKeyRevealed)
                return key;

            return new string('\u2022', 12) + key[^Math.Min(4, key.Length)..];
        }
    }

    private void ToggleApiKeyReveal()
    {
        _isApiKeyRevealed = !_isApiKeyRevealed;
        OnPropertyChanged(nameof(IsApiKeyRevealed));
        OnPropertyChanged(nameof(ApiKeyRevealText));
        OnPropertyChanged(nameof(ApiKeyDisplayText));
    }

    private void NotifyApiKeyChanged()
    {
        OnPropertyChanged(nameof(HasApiKey));
        OnPropertyChanged(nameof(VirusTotalStateText));
        OnPropertyChanged(nameof(ApiKeyDisplayText));
    }

    // ---- Wiring ---------------------------------------------------------------------------

    private void InitializeAlerts()
    {
        AlertAllowCommand = new RelayCommand<object?>(AllowAlert);
        AlertDismissCommand = new RelayCommand<object?>(DismissAlertEvent);
        AlertCopyCommand = new RelayCommand<object?>(CopyAlertEvent);
        RemoveAllowedAppCommand = new RelayCommand<object?>(RemoveAllowedApp);
        ToggleApiKeyRevealCommand = new RelayCommand(ToggleApiKeyReveal);
    }

    private void LoadAlertSettings(AppSettings settings)
    {
        _allowedApps = new HashSet<string>(settings.AllowedApps, StringComparer.OrdinalIgnoreCase);
        _seenApps.Clear();
        foreach (var path in settings.SeenApps)
            _seenApps.Add(path);
        _appAccessAlertsEnabled = settings.AppAccessAlerts;
        _dismissedBlockedSites.Clear();
        _blockedAttempts.Clear();
        BlockedSiteAlerts.Clear();
        RefreshBlockedDomains();

        AllowedApps.Clear();
        foreach (var path in _allowedApps.OrderBy(value => value, StringComparer.OrdinalIgnoreCase))
            AllowedApps.Add(path);

        OnPropertyChanged(nameof(AppAccessAlertsEnabled));
        OnPropertyChanged(nameof(HasAllowedApps));
    }

    /// <summary>Remembers the first public connection of each application for this session.</summary>
    private void TrackAppAccess(IReadOnlyList<ConnectionInfo> connections)
    {
        if (!_appAccessAlertsEnabled)
            return;

        var now = DateTimeOffset.Now;

        foreach (var connection in connections)
        {
            if (connection.IsListening || connection.RemotePort == 0)
                continue;

            // Loopback, LAN and link-local traffic is not "using the internet".
            if (!IsPublicHost(connection.RemoteAddress))
                continue;

            // Process names arrive with the extension ("svchost.exe"), so compare the stem.
            // Some elevated rows only carry the path, so check both sides.
            var processStem = Path.GetFileNameWithoutExtension(connection.ProcessName) ?? string.Empty;
            var pathStem = Path.GetFileNameWithoutExtension(connection.ExecutablePath) ?? string.Empty;
            if (SystemProcesses.Contains(processStem) || SystemProcesses.Contains(pathStem))
                continue;

            var path = string.IsNullOrWhiteSpace(connection.ExecutablePath)
                ? connection.ProcessName
                : connection.ExecutablePath;

            var key = path.ToLowerInvariant();
            if (_allowedApps.Contains(key))
                continue;

            if (!_appAccess.TryGetValue(key, out var track))
            {
                // Only the first internet access ever raises an alert. Persisting the key here
                // keeps a dismissed or allowed app from coming back on the next run.
                if (_seenApps.Contains(key))
                    continue;

                _seenApps.Add(key);
                PersistSeenApp(key);

                track = new AppAccessTrack(key, NameFor(path), path, now);
                _appAccess[key] = track;
                _ = CheckAppReputationAsync(track);
                track.Touch(connection.RemoteEndpoint, now);
                continue;
            }

            var resumed = track.LastSeen < now.AddMinutes(-10);
            track.Touch(connection.RemoteEndpoint, now);
            if (resumed)
                _monitors?.ReportAppOnline(track.Path, track.Name);
        }
    }

    private void RebuildAppAccessAlerts()
    {
        var rows = new List<AppAccessAlertRow>();

        if (_appAccessAlertsEnabled)
        {
            foreach (var track in _appAccess.Values
                         .Where(track => !_allowedApps.Contains(track.Key))
                         .Where(track => !_dismissedAppAlerts.Contains(track.Key))
                         .OrderByDescending(track => track.Risk)
                         .ThenByDescending(track => track.FirstSeen)
                         .Take(30))
            {
                rows.Add(new AppAccessAlertRow(
                    track.Key,
                    track.Name,
                    track.Path,
                    track.EndpointText,
                    $"first {track.FirstSeen:HH:mm:ss}",
                    track.VirusTotalText,
                    track.VirusTotalDetail,
                    track.VirusTotalBrush,
                    track.Path,
                    track.AppInfo,
                    track.FirstSeen));
            }
        }

        RowSync.Apply(AppAccessAlerts, rows, row => row.Key);
        RebuildAlertEvents();
    }

    private void PersistSeenApp(string key)
    {
        try
        {
            var settings = SettingsStore.Load();
            if (settings.SeenApps.Contains(key, StringComparer.OrdinalIgnoreCase))
                return;

            settings.SeenApps.Add(key);
            SettingsStore.Save(settings);
        }
        catch (Exception)
        {
            // The in-memory set still prevents a repeat during this run.
        }
    }

    private async Task CheckAppReputationAsync(AppAccessTrack track)
    {
        if (string.IsNullOrWhiteSpace(track.AppInfo))
        {
            track.AppInfo = await Task.Run(() => AppInfo.Describe(track.Path)).ConfigureAwait(true);
            RebuildAppAccessAlerts();
        }

        if (!_reputation.IsAvailable)
        {
            ApplyAppReputation(track, "VirusTotal: not configured", "Add a key in Settings → VirusTotal.", SeverityBrushes.Low);
            return;
        }

        ApplyAppReputation(track, "VirusTotal: checking…", track.Path, SeverityBrushes.Low);
        var hash = await Task.Run(() => TryHashFile(track.Path)).ConfigureAwait(true);
        if (hash is null)
        {
            ApplyAppReputation(track, "VirusTotal: file not readable", track.Path, SeverityBrushes.Low);
            return;
        }

        try
        {
            var reputation = await _reputation.LookupAsync(hash).ConfigureAwait(true);
            if (reputation is null)
            {
                ApplyAppReputation(track, "VirusTotal: no report", "The service has no file report yet.", SeverityBrushes.Low);
            }
            else if (reputation.Total == 0)
            {
                ApplyAppReputation(track, "VirusTotal: no reports yet", hash, SeverityBrushes.Low);
            }
            else if (reputation.Malicious > 0)
            {
                track.Risk = reputation.Malicious;
                ApplyAppReputation(
                    track,
                    $"VirusTotal: {reputation.Malicious}/{reputation.Total} flagged",
                    reputation.Detail,
                    SeverityBrushes.For(reputation.Severity));
            }
            else
            {
                ApplyAppReputation(
                    track,
                    $"VirusTotal: clean · 0/{reputation.Total}",
                    reputation.Detail,
                    SeverityBrushes.Low);
            }
        }
        catch (Exception)
        {
            ApplyAppReputation(track, "VirusTotal: check failed", "The lookup did not complete.", SeverityBrushes.Low);
        }
    }

    private void ApplyAppReputation(AppAccessTrack track, string text, string detail, Brush brush)
    {
        void Update()
        {
            track.VirusTotalText = text;
            track.VirusTotalDetail = detail;
            track.VirusTotalBrush = brush;
            RebuildAppAccessAlerts();
        }

        if (Application.Current?.Dispatcher is { } dispatcher && !dispatcher.CheckAccess())
            _ = dispatcher.InvokeAsync(Update);
        else
            Update();
    }

    private static string? TryHashFile(string path)
    {
        try
        {
            if (!File.Exists(path))
                return null;

            using var stream = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception)
        {
            return null;
        }
    }

    // ---- Blocked-site attempts -----------------------------------------------------------

    /// <summary>Reloads the hosts-file blocklist after the blocker is toggled or reconfigured.</summary>
    private void RefreshBlockedDomains()
    {
        _blockedDomains = IsWebsiteBlockerEnabled
            ? new HashSet<string>(WebsiteBlocker.GetBlockedDomains(), StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }

    private void TrackBlockedAttempt(string process, string url, string host, DateTimeOffset now)
    {
        if (_blockedDomains.Count == 0 || !IsBlockedHost(host))
            return;

        var key = host.ToLowerInvariant();
        if (_dismissedBlockedSites.Contains(key))
            return;

        if (_blockedAttempts.TryGetValue(key, out var existing))
        {
            // The same blocked tab is sampled every few seconds; only rebuild on a real change.
            if (existing.Url == url && existing.Process == process)
                return;

            existing.LastSeen = now;
            existing.Url = url;
            existing.Process = process;
        }
        else
        {
            _blockedAttempts[key] = new BlockedSiteAttempt(key, host, url, process, now);
        }

        if (_blockedAttempts.Count > 200)
        {
            foreach (var stale in _blockedAttempts
                         .OrderBy(pair => pair.Value.LastSeen)
                         .Take(_blockedAttempts.Count - 150)
                         .Select(pair => pair.Key)
                         .ToList())
            {
                _blockedAttempts.Remove(stale);
            }
        }

        RebuildBlockedSiteAlerts();
    }

    private void RebuildBlockedSiteAlerts()
    {
        var rows = _blockedAttempts.Values
            .OrderByDescending(attempt => attempt.LastSeen)
            .Take(30)
            .Select(attempt => new BlockedSiteAlertRow(
                attempt.Key,
                attempt.Host,
                attempt.Url,
                attempt.Process,
                $"tried {attempt.LastSeen:HH:mm:ss}",
                "Matched the website blocker hosts list.",
                attempt.LastSeen))
            .ToList();

        RowSync.Apply(BlockedSiteAlerts, rows, row => row.Key);
        RebuildAlertEvents();
    }

    /// <summary>Merges first-access and blocked-site events into one newest-first list.</summary>
    private void RebuildAlertEvents()
    {
        var rows = new List<AlertEventRow>(AppAccessAlerts.Count + BlockedSiteAlerts.Count);

        foreach (var app in AppAccessAlerts)
        {
            rows.Add(new AlertEventRow(
                "app:" + app.Key,
                "APP",
                app.App,
                app.Path,
                string.IsNullOrWhiteSpace(app.AppInfo)
                    ? app.EndpointText
                    : $"{app.EndpointText} · {app.AppInfo}",
                app.VirusTotalText,
                app.VirusTotalDetail,
                app.VirusTotalBrush,
                app.SeenText,
                true,
                app,
                null,
                null,
                app.SeenAt));
        }

        foreach (var site in BlockedSiteAlerts)
        {
            rows.Add(new AlertEventRow(
                "site:" + site.Key,
                "BLOCKED",
                site.Host,
                site.Url,
                site.Detail + " · " + site.Process,
                "Blocked by website blocker",
                site.Detail,
                SeverityBrushes.High,
                site.SeenText,
                false,
                null,
                site,
                null,
                site.SeenAt));
        }

        foreach (var monitor in MonitorAlerts)
        {
            rows.Add(new AlertEventRow(
                "monitor:" + monitor.Key,
                monitor.Kind,
                monitor.Title,
                monitor.Detail,
                string.Empty,
                monitor.Kind,
                monitor.Detail,
                monitor.SeverityBrush,
                monitor.SeenText,
                false,
                null,
                null,
                monitor,
                monitor.SeenAt));
        }

        rows.Sort((left, right) => right.SortTime.CompareTo(left.SortTime));
        RowSync.Apply(AlertEvents, rows, row => row.Key);

        OnPropertyChanged(nameof(HasAlertEvents));
        OnPropertyChanged(nameof(AlertsTabLabel));
        OnPropertyChanged(nameof(AlertsSummary));
    }

    private void AllowAlert(object? parameter)
    {
        if (parameter is AlertEventRow { App: { } app })
            AllowApp(app);
    }

    private void DismissAlertEvent(object? parameter)
    {
        if (parameter is not AlertEventRow alert)
            return;

        if (alert.App is { } app)
            DismissAppAlert(app);
        else if (alert.Site is { } site)
            DismissBlockedSite(site);
        else if (alert.Monitor is { } monitor)
        {
            MonitorAlerts.Remove(monitor);
            RebuildAlertEvents();
        }
    }

    private void CopyAlertEvent(object? parameter)
    {
        if (parameter is not AlertEventRow alert)
            return;

        if (alert.App is { } app)
            CopyAppAlert(app);
        else if (alert.Site is { } site)
            CopyBlockedSite(site);
        else if (alert.Monitor is { } monitor)
            CopyMonitorAlert(monitor);
    }

    private void DismissBlockedSite(object? parameter)
    {
        if (parameter is not BlockedSiteAlertRow alert)
            return;

        _dismissedBlockedSites.Add(alert.Key);
        _blockedAttempts.Remove(alert.Key);
        RebuildBlockedSiteAlerts();
    }

    private void CopyBlockedSite(object? parameter)
    {
        if (parameter is not BlockedSiteAlertRow alert)
            return;

        var text = string.Join(
            Environment.NewLine,
            $"Blocked-site attempt: {alert.Host}",
            $"URL: {alert.Url}",
            $"Process: {alert.Process}",
            $"Seen: {alert.SeenText}",
            alert.Detail);

        try
        {
            Clipboard.SetText(text);
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException or InvalidOperationException)
        {
            // Clipboard was locked by another process; the user can retry.
        }
    }

    private bool IsBlockedHost(string host) => DomainMatcher.Matches(host, _blockedDomains);

    private void DismissAppAlert(object? parameter)
    {
        if (parameter is not AppAccessAlertRow alert)
            return;

        _dismissedAppAlerts.Add(alert.Key);
        RebuildAppAccessAlerts();
    }

    private void AllowApp(object? parameter)
    {
        if (parameter is not AppAccessAlertRow alert)
            return;

        _allowedApps.Add(alert.Key);
        _dismissedAppAlerts.Add(alert.Key);

        var settings = SettingsStore.Load();
        if (!settings.AllowedApps.Contains(alert.Key, StringComparer.OrdinalIgnoreCase))
        {
            settings.AllowedApps.Add(alert.Key);
            SettingsStore.Save(settings);
        }

        ReloadAllowedApps();
        RebuildAppAccessAlerts();
    }

    private void CopyAppAlert(object? parameter)
    {
        if (parameter is not AppAccessAlertRow alert)
            return;

        var text = string.Join(
            Environment.NewLine,
            $"{alert.App} opened an internet connection",
            $"Path: {alert.Path}",
            $"Remotes: {alert.EndpointText}",
            $"Seen: {alert.SeenText}");

        try
        {
            Clipboard.SetText(text);
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException or InvalidOperationException)
        {
            // Clipboard was locked by another process; the user can retry.
        }
    }

    private void RemoveAllowedApp(object? parameter)
    {
        if (parameter is not string path)
            return;

        _allowedApps.Remove(path);

        var settings = SettingsStore.Load();
        settings.AllowedApps.RemoveAll(value => string.Equals(value, path, StringComparison.OrdinalIgnoreCase));
        SettingsStore.Save(settings);

        ReloadAllowedApps();
    }

    private void ReloadAllowedApps()
    {
        AllowedApps.Clear();
        foreach (var path in _allowedApps.OrderBy(value => value, StringComparer.OrdinalIgnoreCase))
            AllowedApps.Add(path);

        OnPropertyChanged(nameof(HasAllowedApps));
    }

    private static string NameFor(string path)
    {
        var name = Path.GetFileNameWithoutExtension(path);
        return string.IsNullOrWhiteSpace(name) ? path : name;
    }

    /// <summary>First time an application was seen reaching a public address.</summary>
    private sealed class AppAccessTrack(string key, string name, string path, DateTimeOffset firstSeen)
    {
        private readonly HashSet<string> _endpoints = new(StringComparer.OrdinalIgnoreCase);

        public string Key { get; } = key;
        public string Name { get; } = name;
        public string Path { get; } = path;
        public DateTimeOffset FirstSeen { get; } = firstSeen;
        public DateTimeOffset LastSeen { get; private set; } = firstSeen;
        public string LastEndpoint { get; private set; } = "—";
        public string VirusTotalText { get; set; } = "VirusTotal: waiting";
        public string VirusTotalDetail { get; set; } = string.Empty;
        public Brush VirusTotalBrush { get; set; } = SeverityBrushes.Low;
        public string AppInfo { get; set; } = string.Empty;
        public int Risk { get; set; }

        public string EndpointText => _endpoints.Count == 0
            ? "no endpoint recorded"
            : $"{_endpoints.Count} remote host(s) · latest {LastEndpoint}";

        public void Touch(string endpoint, DateTimeOffset now)
        {
            LastSeen = now;
            LastEndpoint = endpoint;
            _endpoints.Add(endpoint);
        }
    }

    /// <summary>A browser navigation that matched a domain in the website blocker.</summary>
    private sealed class BlockedSiteAttempt(
        string key,
        string host,
        string url,
        string process,
        DateTimeOffset firstSeen)
    {
        public string Key { get; } = key;
        public string Host { get; } = host;
        public string Url { get; set; } = url;
        public string Process { get; set; } = process;
        public DateTimeOffset FirstSeen { get; } = firstSeen;
        public DateTimeOffset LastSeen { get; set; } = firstSeen;
    }
}
