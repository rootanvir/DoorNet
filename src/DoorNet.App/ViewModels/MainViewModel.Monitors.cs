using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Media;
using DoorNet.App.Platform;
using DoorNet.Capture;

namespace DoorNet.App.ViewModels;

/// <summary>
/// Background security monitors: proxy/DNS/firewall changes, ARP spoofing, RDP, new LAN
/// devices, system driver files, Wi-Fi evil twins and suspicious hosts. Events land in the
/// same single Alerts list as the app/blocked-site events.
/// </summary>
public sealed partial class MainViewModel
{
    private SecurityMonitors? _monitors;
    private string _monitorStatusText = "Security monitors are off.";

    public ObservableCollection<MonitorAlertRow> MonitorAlerts { get; } = [];
    public ObservableCollection<MonitorFeatureRow> MonitorFeatures { get; } = [];

    public string MonitorStatusText { get => _monitorStatusText; private set => SetProperty(ref _monitorStatusText, value); }

    public string MonitorSummaryText =>
        MonitorFeatures.Count == 0
            ? "No monitors"
            : $"{MonitorFeatures.Count(row => row.IsEnabled)} of {MonitorFeatures.Count} monitors";

    private static readonly (MonitorFeature Feature, string Name, string Detail)[] MonitorCatalog =
    [
        (MonitorFeature.SystemFiles, "System file monitor", "Driver (.sys) and hosts-file changes"),
        (MonitorFeature.Devices, "Device list monitor", "A new device appears in the ARP table"),
        (MonitorFeature.Proxy, "Proxy settings monitor", "Proxy, PAC and auto-config changes"),
        (MonitorFeature.Dns, "DNS server monitor", "Adapter DNS server changes"),
        (MonitorFeature.Arp, "ARP spoof detection", "Gateway MAC change or duplicate MAC"),
        (MonitorFeature.Rdp, "RDP detection", "TCP 3389 listener and connections"),
        (MonitorFeature.Firewall, "Firewall rule monitor", "Windows firewall rule changes"),
        (MonitorFeature.Wifi, "Wi-Fi evil twin", "Same SSID advertised open and secured"),
        (MonitorFeature.SuspiciousHosts, "Suspicious host monitor", "Local URL score of 50 or more"),
        (MonitorFeature.InternetAccess, "Internet access monitor", "Known app resumes after 10+ minutes"),
        (MonitorFeature.WhileAway, "While you were away", "Idle for 5 minutes, then a digest")
    ];

    private void InitializeMonitors()
    {
        var settings = SettingsStore.Load();
        var flags = settings.MonitorFeatures >= 0
            ? (MonitorFeature)settings.MonitorFeatures
            : settings.SecurityMonitors
                ? MonitorFeature.All
                : MonitorFeature.None;

        _monitors = new SecurityMonitors(OnMonitorEvent, OnMonitorStatus)
        {
            EnabledFeatures = flags
        };

        foreach (var (feature, name, detail) in MonitorCatalog)
        {
            MonitorFeatures.Add(new MonitorFeatureRow(
                feature,
                name,
                detail,
                flags.HasFlag(feature),
                ToggleMonitorFeature));
        }

        if (settings.MonitorFeatures < 0)
        {
            settings.MonitorFeatures = (int)flags;
            SettingsStore.Save(settings);
        }

        _monitors.Start();
        MonitorStatusText = flags == MonitorFeature.None
            ? "All security monitors are off."
            : _monitors.StatusText;

        OnPropertyChanged(nameof(MonitorSummaryText));
    }

    private void ToggleMonitorFeature(MonitorFeatureRow row)
    {
        if (_monitors is null)
            return;

        var flags = _monitors.EnabledFeatures;
        flags = row.IsEnabled ? flags | row.Feature : flags & ~row.Feature;
        _monitors.EnabledFeatures = flags;

        var settings = SettingsStore.Load();
        settings.MonitorFeatures = (int)flags;
        settings.SecurityMonitors = flags != MonitorFeature.None;
        SettingsStore.Save(settings);

        MonitorStatusText = flags == MonitorFeature.None
            ? "All security monitors are off."
            : _monitors.StatusText;

        OnPropertyChanged(nameof(MonitorSummaryText));
    }

    private void OnMonitorEvent(MonitorEvent monitorEvent, bool whileAway)
    {
        void Add()
        {
            if (MonitorAlerts.Any(row => string.Equals(row.Key, monitorEvent.Key, StringComparison.OrdinalIgnoreCase)))
                return;

            MonitorAlerts.Insert(0, new MonitorAlertRow(
                monitorEvent.Key,
                monitorEvent.Kind,
                monitorEvent.Title,
                monitorEvent.Detail,
                $"{monitorEvent.SeenAt:HH:mm:ss}",
                BrushFor(monitorEvent.Kind),
                monitorEvent.SeenAt));

            while (MonitorAlerts.Count > 50)
                MonitorAlerts.RemoveAt(MonitorAlerts.Count - 1);

            RebuildAlertEvents();
        }

        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
            Add();
        else
            _ = dispatcher.InvokeAsync(Add);
    }

    private void OnMonitorStatus(string status)
    {
        void Apply() => MonitorStatusText = status;

        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
            Apply();
        else
            _ = dispatcher.InvokeAsync(Apply);
    }

    private void CopyMonitorAlert(MonitorAlertRow alert)
    {
        var text = string.Join(
            Environment.NewLine,
            $"{alert.Kind}: {alert.Title}",
            alert.Detail,
            $"Seen: {alert.SeenText}");

        try
        {
            Clipboard.SetText(text);
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException or InvalidOperationException)
        {
        }
    }

    private static Brush BrushFor(string kind) => kind switch
    {
        "ARP" or "WI-FI" or "SUSPICIOUS HOST" => SeverityBrushes.High,
        "RDP" or "FIREWALL" or "SYSTEM FILE" => SeverityBrushes.Medium,
        "DEVICE" or "WHILE AWAY" => SeverityBrushes.Low,
        _ => SeverityBrushes.Medium
    };
}

/// <summary>One enable/disable row in Rules → Security monitors.</summary>
public sealed class MonitorFeatureRow : ObservableObject, IRuleToggle
{
    private readonly Action<MonitorFeatureRow> _toggle;
    private bool _isEnabled;

    public MonitorFeatureRow(
        MonitorFeature feature,
        string name,
        string detail,
        bool isEnabled,
        Action<MonitorFeatureRow> toggle)
    {
        Feature = feature;
        Name = name;
        Detail = detail;
        _isEnabled = isEnabled;
        _toggle = toggle;
    }

    public MonitorFeature Feature { get; }
    public string Name { get; }
    public string Detail { get; }

    public string RuleName => Name;
    public string RuleDetail => Detail;
    public string RuleGroup => "Security monitors";

    public bool RuleIsEnabled
    {
        get => IsEnabled;
        set => IsEnabled = value;
    }

    public bool IsEnabled
    {
        get => _isEnabled;
        set
        {
            if (!SetProperty(ref _isEnabled, value))
                return;

            OnPropertyChanged(nameof(RuleIsEnabled));
            _toggle(this);
        }
    }
}
