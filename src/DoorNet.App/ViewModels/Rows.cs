using System.Windows.Media;
using DoorNet.Capture;
using DoorNet.Core.Scanning;

namespace DoorNet.App.ViewModels;

/// <summary>One host in the scanner table.</summary>
public sealed record ScannerRow(
    string Kind,
    string Glyph,
    string Name,
    string Ip,
    string Mac,
    string System,
    string Vendor,
    string Ports,
    string Latency,
    string StateText,
    Brush StateBrush,
    bool IsActive,
    string Tooltip)
{
    public static readonly Brush ActiveBrush = Frozen("#35E08E");
    public static readonly Brush IdleBrush = Frozen("#5A6C7E");

    public static string GlyphFor(DeviceKind kind) => kind switch
    {
        DeviceKind.ThisDevice or DeviceKind.Computer => "\uE839",
        DeviceKind.Router => "\uE968",
        DeviceKind.Phone => "\uE8EA",
        DeviceKind.Tablet => "\uE70A",
        DeviceKind.Printer => "\uE749",
        DeviceKind.Tv => "\uE7F4",
        DeviceKind.Speaker => "\uE8D6",
        DeviceKind.Camera => "\uE722",
        DeviceKind.Console => "\uE7FC",
        DeviceKind.InternetOfThings => "\uE945",
        _ => "\uE897"
    };

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>One open TCP port in the port-scan results table.</summary>
public sealed record PortScanRow(
    string Port,
    string Service,
    string StateText,
    Brush StateBrush,
    string Latency,
    string Tooltip)
{
    public static readonly Brush OpenBrush = Frozen("#35E08E");

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>One BSSID in the Wi-Fi scanner table.</summary>
public sealed record WifiRow(
    string Ssid,
    string Bssid,
    int SignalPercent,
    string Signal,
    Brush SignalBrush,
    string Channel,
    string Security,
    string Radio,
    string StateText,
    Brush StateBrush,
    string Tooltip)
{
    public static readonly Brush ConnectedBrush = Frozen("#35E08E");
    public static readonly Brush VisibleBrush = Frozen("#5B8FB9");
    private static readonly Brush MediumBrush = Frozen("#F5B95C");
    private static readonly Brush WeakBrush = Frozen("#F27983");

    public static Brush SignalBrushFor(int percent) =>
        percent >= 70 ? ConnectedBrush : percent >= 40 ? MediumBrush : WeakBrush;

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>One Bluetooth LE advertiser in the Bluetooth table.</summary>
public sealed record BluetoothRow(
    string Name,
    string Vendor,
    string Type,
    string Address,
    string Signal,
    Brush SignalBrush,
    string Connectable,
    string Services,
    string Tooltip)
{
    private static readonly Brush StrongBrush = Frozen("#35E08E");
    private static readonly Brush MediumBrush = Frozen("#F5B95C");
    private static readonly Brush WeakBrush = Frozen("#F27983");

    public static Brush SignalBrushFor(short rssi) =>
        rssi >= -60 ? StrongBrush : rssi >= -80 ? MediumBrush : WeakBrush;

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>One device in the UPnP discovery table.</summary>
public sealed record UpnpRow(
    string Name,
    string Type,
    string Vendor,
    string Model,
    string Address,
    string Tooltip);

/// <summary>One OpenStreetMap place near the current location.</summary>
public sealed record NearbyPlaceRow(
    string Name,
    string Category,
    string Distance,
    string Direction,
    Brush GroupBrush,
    double Latitude,
    double Longitude,
    string Tooltip)
{
    private static readonly Brush FoodBrush = Frozen("#F5B95C");
    private static readonly Brush ShoppingBrush = Frozen("#4C9BFF");
    private static readonly Brush HealthBrush = Frozen("#F27983");
    private static readonly Brush TransportBrush = Frozen("#35E08E");
    private static readonly Brush LeisureBrush = Frozen("#2DD4BF");
    private static readonly Brush ServicesBrush = Frozen("#A78BFA");
    private static readonly Brush TravelBrush = Frozen("#E879C7");
    private static readonly Brush OtherBrush = Frozen("#5A6C7E");

    public static Brush BrushFor(string group) => group switch
    {
        "Food" => FoodBrush,
        "Shopping" => ShoppingBrush,
        "Health" => HealthBrush,
        "Transport" => TransportBrush,
        "Leisure" => LeisureBrush,
        "Services" => ServicesBrush,
        "Travel" => TravelBrush,
        _ => OtherBrush
    };

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>A place saved from the GPS panel.</summary>
public sealed record SavedPlaceRow(
    string Name,
    string Coordinates,
    string Distance,
    double Latitude,
    double Longitude,
    string Tooltip);

/// <summary>One readable flow in the packet inspector.</summary>
public sealed record PacketFlowRow(
    string Key,
    string Time,
    string Process,
    string Kind,
    string Method,
    string Target,
    string Payload,
    string ResponsePreview,
    string Status,
    string Size,
    string Duration,
    bool Encrypted,
    string Tooltip,
    PacketFlow Flow);

/// <summary>One geofence entry/exit event.</summary>
public sealed record GeofenceAlertRow(string Time, string Message, Brush Brush);

/// <summary>One aircraft or vehicle in the ADS-B list.</summary>
public sealed record AircraftRow(
    string Callsign,
    string Type,
    string Category,
    string Altitude,
    string Speed,
    string Heading,
    string Distance,
    string Squawk,
    double Latitude,
    double Longitude,
    Brush CategoryBrush,
    string Tooltip)
{
    private static readonly Brush HelicopterBrush = Frozen("#F5B95C");
    private static readonly Brush HeavyBrush = Frozen("#F27983");
    private static readonly Brush PlaneBrush = Frozen("#4C9BFF");
    private static readonly Brush GroundBrush = Frozen("#5A6C7E");

    public static Brush BrushFor(string category) =>
        category.Contains("Helicopter", StringComparison.OrdinalIgnoreCase) ? HelicopterBrush
        : category.Contains("Heavy", StringComparison.OrdinalIgnoreCase)
          || category.Contains("Large", StringComparison.OrdinalIgnoreCase) ? HeavyBrush
        : category.Contains("Ground", StringComparison.OrdinalIgnoreCase) ? GroundBrush
        : PlaneBrush;

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>A flat row for the connection grid.</summary>
public sealed record ConnectionRow(
    string Key,
    string ProcessName,
    string Protocol,
    string Local,
    string Remote,
    string State,
    Brush StateBrush,
    ImageSource? Icon,
    string? ExecutablePath,
    string Tooltip)
{
    public static readonly Brush LiveBrush = Frozen("#35E08E");
    public static readonly Brush ListenBrush = Frozen("#5B8FB9");
    public static readonly Brush IdleBrush = Frozen("#5A6C7E");
    public static readonly Brush ClosingBrush = Frozen("#F5B95C");

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>A flat row for the per-application list, aggregated across processes.</summary>
public sealed record AppRow(
    string GroupKey,
    string Name,
    string Initial,
    Brush Accent,
    ImageSource? Icon,
    string DetailText,
    string DownloadText,
    string UploadText,
    string DownloadTotalText,
    string UploadTotalText,
    double DownloadScale,
    double UploadScale,
    bool DownloadIdle,
    bool UploadIdle,
    bool ShowMeters,
    string? ExecutablePath,
    bool InBlocked,
    bool OutBlocked,
    bool IsExpanded,
    IReadOnlyList<AppProcessRow> Processes,
    IReadOnlyList<string> Tabs,
    bool TabsExpanded,
    IReadOnlyList<string> VisibleTabs,
    string TabsPageText,
    bool HasTabPages,
    bool HasPreviousTabs,
    bool HasNextTabs,
    string Tooltip)
{
    /// <summary>False for protected processes the shell cannot give us an image for.</summary>
    public bool HasIcon => Icon is not null;

    public string InStateText => InBlocked ? "Blocked" : "Allowed";

    public string OutStateText => OutBlocked ? "Blocked" : "Allowed";

    public bool HasTabs => Tabs.Count > 0;

    /// <summary>Tabs are only visible while the application row itself is expanded.</summary>
    public bool ShowTabsSection => IsExpanded && HasTabs;

    public string TabsHeader => $"Tabs ({Tabs.Count})";
}

/// <summary>One process behind an aggregated application row.</summary>
public sealed record AppProcessRow(
    int ProcessId,
    string Name,
    string PidText,
    string DetailText,
    string DownloadText,
    string UploadText,
    string TotalText,
    ImageSource? Icon);

/// <summary>Connections for one application, collapsible in the Live connections list.</summary>
public sealed record ConnectionGroupRow(
    string GroupKey,
    string Name,
    string Initial,
    Brush Accent,
    ImageSource? Icon,
    string Summary,
    bool IsExpanded,
    IReadOnlyList<ConnectionRow> Connections,
    string Tooltip,
    string ProtocolSummary,
    string LocalSummary,
    string RemoteSummary,
    string StateSummary,
    Brush StateBrush)
{
    public bool HasIcon => Icon is not null;

    public bool HasConnections => Connections.Count > 0;
}

/// <summary>Deterministic accent colours so an app keeps the same badge across runs.</summary>
public static class AccentPalette
{
    private static readonly Brush[] Colors =
    [
        Frozen("#3DDC97"), Frozen("#4C9BFF"), Frozen("#A78BFA"), Frozen("#F5B95C"),
        Frozen("#F27983"), Frozen("#2DD4BF"), Frozen("#E879C7"), Frozen("#9CCC65")
    ];

    public static Brush For(string name)
    {
        var hash = 17;
        foreach (var c in name)
            hash = unchecked((hash * 31) + c);

        return Colors[Math.Abs(hash) % Colors.Length];
    }

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>One scored address in the Rules → Analysis list.</summary>
public sealed record UrlFindingRow(
    string Key,
    string Url,
    string Host,
    string Process,
    string ScoreText,
    string VerdictText,
    string SeverityText,
    Brush SeverityBrush,
    string Reasons,
    string LastSeenText,
    bool IsSuspicious);

/// <summary>A browser navigation that matched the website blocker.</summary>
public sealed record BlockedSiteAlertRow(
    string Key,
    string Host,
    string Url,
    string Process,
    string SeenText,
    string Detail,
    DateTimeOffset SeenAt);

/// <summary>An application seen reaching the internet for the first time.</summary>
public sealed record AppAccessAlertRow(
    string Key,
    string App,
    string Path,
    string EndpointText,
    string SeenText,
    string VirusTotalText,
    string VirusTotalDetail,
    Brush VirusTotalBrush,
    string Detail,
    string AppInfo,
    DateTimeOffset SeenAt);

/// <summary>A security-monitor event shown in the Alerts list.</summary>
public sealed record MonitorAlertRow(
    string Key,
    string Kind,
    string Title,
    string Detail,
    string SeenText,
    Brush SeverityBrush,
    DateTimeOffset SeenAt);

/// <summary>One line in the combined Alerts list: app, blocked site or monitor event.</summary>
public sealed record AlertEventRow(
    string Key,
    string Kind,
    string Title,
    string Subtitle,
    string Detail,
    string StatusText,
    string StatusDetail,
    Brush StatusBrush,
    string TimeText,
    bool IsApp,
    AppAccessAlertRow? App,
    BlockedSiteAlertRow? Site,
    MonitorAlertRow? Monitor,
    DateTimeOffset SortTime);

/// <summary>Colours shared by the threat rows; scores are advisory, so they stay readable.</summary>
public static class SeverityBrushes
{
    public static readonly Brush Critical = Frozen("#F27983");
    public static readonly Brush High = Frozen("#F5B95C");
    public static readonly Brush Medium = Frozen("#5B8FB9");
    public static readonly Brush Low = Frozen("#5A6C7E");

    public static Brush For(Core.Threats.ThreatSeverity severity) => severity switch
    {
        Core.Threats.ThreatSeverity.Critical => Critical,
        Core.Threats.ThreatSeverity.High => High,
        Core.Threats.ThreatSeverity.Medium => Medium,
        _ => Low
    };

    public static Brush For(Core.Threats.UrlCategory category) => category switch
    {
        Core.Threats.UrlCategory.Danger => Critical,
        Core.Threats.UrlCategory.Suspicious => High,
        Core.Threats.UrlCategory.Watch => Medium,
        _ => Low
    };

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>
/// Common shape for a rule switch. The website-blocker categories and the security monitors
/// both appear in the same switch list, so the UI binds to these aliases rather than to two
/// different row types.
/// </summary>
public interface IRuleToggle
{
    string RuleName { get; }
    string RuleDetail { get; }
    string RuleGroup { get; }
    bool RuleIsEnabled { get; set; }
}

/// <summary>One line in the Traffic tab: a socket, a scored page, or the ICMP line.</summary>
public sealed record TrafficRow(
    string Key,
    string Tag,
    Brush TagBrush,
    string Agent,
    string Direction,
    string Protocol,
    string Endpoint,
    string State,
    string Detail,
    string ScoreText,
    string SeenText,
    bool IsSuspicious);

/// <summary>One entry in the Traffic protocol filter, with the count of matching rows.</summary>
public sealed record ProtocolFilterOption(string Key, string Label, int Count)
{
    public string Display => Count > 0 ? $"{Label} ({Count})" : Label;
}
