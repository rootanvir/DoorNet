using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;
using DoorNet.App.Collections;
using DoorNet.App.Platform;
using DoorNet.Capture;
using DoorNet.Core.Abstractions;
using DoorNet.Core.Aggregation;
using DoorNet.Core.Capture;
using DoorNet.Core.Collections;
using DoorNet.Core.Formatting;
using DoorNet.Core.Firewall;
using DoorNet.Core.Models;
using DoorNet.Core.Scanning;
using DoorNet.Core.Threats;
namespace DoorNet.App.ViewModels;

/// <summary>
/// Drives the dashboard: one 1 Hz timer, one sampler, and two row collections that are
/// synchronised in place so the UI never flickers.
/// </summary>
public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    private const int HistoryCapacity = 90;
    private const int TabPageSize = 10;
    private const int MaxConnectionRows = 400;
    private const int MaxUrlTracks = 300;
    private static readonly TimeSpan UrlTrackRetention = TimeSpan.FromMinutes(30);

    private readonly IThroughputSource _throughputSource;
    private readonly IConnectionSource _connectionSource;
    private readonly IPerAppUsageSource _perAppSource;
    private readonly IFirewallController _firewall;
    private readonly ThroughputSampler _sampler = new();
    private readonly RingBuffer<ThroughputPoint> _history = new(HistoryCapacity);
    private readonly UsageTotals _usageTotals = new();
    private readonly HashSet<string> _expanded = new(StringComparer.Ordinal);
    private readonly GeoLocator _geo = new();
    private readonly NetworkScanner _scanner = new();
    private readonly PortScanner _portScanner = new();
    private readonly WifiScanner _wifiScanner = new();
    private readonly BluetoothScanner _bluetoothScanner = new();
    private readonly LocationScanner _locationScanner = new();
    private readonly LocationInsights _locationInsights = new();
    private readonly UpnpScanner _upnpScanner = new();
    private readonly MacVendorLookup _macVendors = new();
    private readonly Dictionary<string, GeoPoint> _remoteGeo = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _geoPending = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _geoFailed = new(StringComparer.OrdinalIgnoreCase);
    private GeoPoint? _selfGeo;
    private IReadOnlyList<GeoMarker> _mapMarkers = Array.Empty<GeoMarker>();
    private IReadOnlyDictionary<string, BrowserTabInfo> _browserTabs =
        new Dictionary<string, BrowserTabInfo>(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _tabsExpanded = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _tabPages = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _tabProbeCts = new();
    private readonly DispatcherTimer _timer;
    private readonly DispatcherTimer _trafficTimer;
    private bool _trafficSampling;
    private readonly Dictionary<string, UrlTrack> _urlTracks = new(StringComparer.OrdinalIgnoreCase);
    private readonly VirusTotalClient _reputation = new();
    private Dictionary<string, RecentTraffic> _recentTraffic = new(StringComparer.Ordinal);
    private List<TrafficRow> _allTraffic = [];
    private string _selectedFilterKey = "all";
    private static readonly TimeSpan TrafficRetention = TimeSpan.FromSeconds(8);

    private bool _tickRunning;
    private bool _isCapturing = true;
    private bool _disposed;
    private bool _isNetworkIdle = true;
    private AppTheme _theme = AppTheme.Dark;
    private double _peakDown;
    private double _peakUp;
    private double _intervalSeconds = 1;
    private DateTimeOffset _lastTickAt = DateTimeOffset.Now;

    private string _downValue = "0";
    private string _downUnit = "B/s";
    private string _upValue = "0";
    private string _upUnit = "B/s";
    private string _totalValue = "0";
    private string _totalUnit = "B";
    private string _downPeakText = "peak 0 B/s";
    private string _upPeakText = "peak 0 B/s";
    private string _sessionSplitText = "↓ 0 B   ↑ 0 B";
    private string _adapterSummary = "Detecting adapters…";
    private string _statusText = "Live";
    private string _captureButtonLabel = "Pause";
    private string? _lastError;
    private int _connectionCount;
    private int _appCount;
    private IReadOnlyList<ThroughputPoint> _chartPoints = Array.Empty<ThroughputPoint>();
    private bool _isScanning;
    private string _scannerStatus = "Not scanned yet — run a scan to list the devices on this network.";
    private string _scannerSubnet = "—";
    private string _scannerSummary = string.Empty;
    private bool _isPortScanning;
    private string _portScanHost = string.Empty;
    private string _portScanSpec = "Common";
    private string _portScanStatus = "Choose a host and run a scan to see which TCP services answer.";
    private string _portScanSummary = string.Empty;
    private string _portScanTarget = "—";
    private string _portScanEmptyTitle = "No port scan yet";
    private string _portScanEmptyText = "Enter a host name or IP, choose the ports, then run a scan.";
    private CancellationTokenSource? _portScanCts;
    private bool _isWifiScanning;
    private string _wifiStatus = "Run a scan to list nearby access points.";
    private string _wifiSummary = string.Empty;
    private string _wifiInterface = "—";
    private string _wifiEmptyTitle = "No Wi-Fi scan yet";
    private string _wifiEmptyText = "Scan to list access points, channels, signal and security.";
    private bool _isBluetoothScanning;
    private string _bluetoothStatus = "Listen for nearby Bluetooth LE devices for eight seconds.";
    private string _bluetoothSummary = string.Empty;
    private string _bluetoothEmptyTitle = "No Bluetooth scan yet";
    private string _bluetoothEmptyText = "Keep the target device awake and advertising, then run a scan.";
    private CancellationTokenSource? _bluetoothCts;
    private bool _isLocating;
    private string _locationStatus = "Find a GPS or Windows location fix, or fall back to city-level IP location.";
    private string _locationCoordinates = "—";
    private string _locationAccuracy = "—";
    private string _locationAltitude = "—";
    private string _locationSpeed = "—";
    private string _locationHeading = "—";
    private string _locationAddress = "—";
    private string _locationSource = "—";
    private string _locationCity = "—";
    private string _locationNetwork = "—";
    private string _locationUpdated = "—";
    private string _locationNote = "Windows location is tried first. Access can be allowed in Settings → Privacy → Location.";
    private string _locationInsightsStatus = string.Empty;
    private string _locationNearbySummary = "No nearby places loaded yet.";
    private IReadOnlyList<NearbyPlace> _nearbyMapPlaces = [];
    private bool _isApproximateLocation;
    private double _locationLatitude = double.NaN;
    private double _locationLongitude = double.NaN;
    private CancellationTokenSource? _locationInsightsCts;
    private IReadOnlyList<GeoMarker> _locationMapMarkers = Array.Empty<GeoMarker>();
    private bool _hasLocationFix;
    private bool _isUpnpScanning;
    private string _upnpStatus = "Discover routers, TVs, consoles and media servers that answer SSDP.";
    private string _upnpSummary = string.Empty;
    private string _upnpEmptyTitle = "No UPnP scan yet";
    private string _upnpEmptyText = "Run a scan to list UPnP devices on this network.";
    private int _analyzedUrlCount;
    private int _suspiciousUrlCount;
    private bool _rebuilding;
    private bool _rebuildQueued;
    private string _apiKeyInput = string.Empty;
    private string _urlScanSummary = "No browser page seen yet — open one and DoorNet scores it within a few seconds.";
    private string _trafficSummary = "Collecting traffic…";
    private string _icmpSummary = "no ICMP echo traffic seen yet";
    private LocalNetworkInfo? _localNetwork;

    public MainViewModel()
        : this(
            CaptureStack.CreateThroughputSource(),
            CaptureStack.CreateConnectionSource(),
            CaptureStack.CreatePerAppUsageSource(),
            CaptureStack.CreateFirewallController())
    {
    }

    public MainViewModel(
        IThroughputSource throughputSource,
        IConnectionSource connectionSource,
        IPerAppUsageSource perAppSource,
        IFirewallController firewall)
    {
        _throughputSource = throughputSource;
        _connectionSource = connectionSource;
        _perAppSource = perAppSource;
        _firewall = firewall;

        ToggleCaptureCommand = new RelayCommand(ToggleCapture);
        ResetSessionCommand = new RelayCommand(ResetSession);
        RestartElevatedCommand = new RelayCommand(RestartElevated);
        _theme = ThemeManager.Current;
        ToggleThemeCommand = new RelayCommand(ToggleTheme);
        ToggleDownloadCommand = new RelayCommand<object?>(row => ToggleDirection(row, FirewallDirection.In));
        ToggleUploadCommand = new RelayCommand<object?>(row => ToggleDirection(row, FirewallDirection.Out));
        ToggleExpandCommand = new RelayCommand<object?>(ToggleExpand);
        ToggleTabsCommand = new RelayCommand<object?>(ToggleTabsSection);
        PreviousTabsCommand = new RelayCommand<object?>(row => ChangeTabPage(row, -1));
        NextTabsCommand = new RelayCommand<object?>(row => ChangeTabPage(row, 1));
        ToggleFirewallCommand = new RelayCommand(ToggleFirewall);
        ScanNetworkCommand = new RelayCommand(() => _ = ScanNetworkAsync());
        RunPortScanCommand = new RelayCommand(() => _ = RunPortScanAsync());
        CancelPortScanCommand = new RelayCommand(CancelPortScan);
        UsePortPresetCommand = new RelayCommand<object?>(UsePortPreset);
        ScanDevicePortsCommand = new RelayCommand<object?>(ScanDevicePorts);
        ScanWifiCommand = new RelayCommand(() => _ = ScanWifiAsync());
        ScanBluetoothCommand = new RelayCommand(() => _ = ScanBluetoothAsync());
        CancelBluetoothCommand = new RelayCommand(CancelBluetoothScan);
        FindLocationCommand = new RelayCommand(() => _ = FindLocationAsync());
        ScanUpnpCommand = new RelayCommand(() => _ = ScanUpnpAsync());
        SaveApiKeyCommand = new RelayCommand(SaveApiKey);
        ClearApiKeyCommand = new RelayCommand(ClearApiKey);
        SelectProtocolFilterCommand = new RelayCommand<object?>(SelectProtocolFilter);
        InitializeLocationTools();
        InitializeWebsiteBlocker();
        InitializeBrowserTrust();
        InitializeReset();
        InitializeInspector();
        InitializeAlerts();
        InitializeMonitors();
        InitializeRuleToggles();

        var settings = SettingsStore.Load();
        LoadAlertSettings(settings);

        CanOfferElevation = !Environment.IsPrivilegedProcess;

        ElevationNote = Environment.IsPrivilegedProcess
            ? "Elevated session · kernel ETW per-app bytes"
            : "Standard user · aggregate counters only";

        PerAppNote = _perAppSource.IsAvailable
            ? "Per-app rates and totals come from the kernel ETW session; totals reset with the session."
            : $"Per-app bytes unavailable: {_perAppSource.UnavailableReason ?? "unknown reason."}";

        _timer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromSeconds(1)
        };
        _timer.Tick += (_, _) => _ = TickAsync();

        // Sockets come and go in well under a second (curl, short API calls), so sample faster
        // than the dashboard tick and remember what disappeared for a few seconds.
        _trafficTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(500)
        };
        _trafficTimer.Tick += (_, _) => _ = SampleTrafficAsync();

        _timer.Start();
        _trafficTimer.Start();
        SeedHistory();
        _ = TickAsync();
        _ = LocateSelfAsync();
        _ = LoadLocalNetworkAsync();
        _ = ProbeTabsLoopAsync(_tabProbeCts.Token);
    }

    public ObservableCollection<ConnectionGroupRow> Connections { get; } = [];
    public ObservableCollection<AppRow> Apps { get; } = [];
    public ObservableCollection<ScannerRow> ScanDevices { get; } = [];
    public ObservableCollection<PortScanRow> PortScanResults { get; } = [];
    public ObservableCollection<WifiRow> WifiNetworks { get; } = [];
    public ObservableCollection<BluetoothRow> BluetoothDevices { get; } = [];
    public ObservableCollection<UpnpRow> UpnpDevices { get; } = [];
    public ObservableCollection<NearbyPlaceRow> NearbyPlaces { get; } = [];
    public ObservableCollection<UrlFindingRow> UrlFindings { get; } = [];
    public ObservableCollection<TrafficRow> Traffic { get; } = [];

    /// <summary>Protocol choices for the Traffic filter, rebuilt from what is on screen.</summary>
    public ObservableCollection<ProtocolFilterOption> ProtocolFilters { get; } = [];

    public RelayCommand ToggleCaptureCommand { get; }
    public RelayCommand ResetSessionCommand { get; }
    public RelayCommand RestartElevatedCommand { get; }
    public RelayCommand ToggleThemeCommand { get; }
    public RelayCommand<object?> ToggleDownloadCommand { get; }
    public RelayCommand<object?> ToggleUploadCommand { get; }
    public RelayCommand<object?> ToggleExpandCommand { get; }
    public RelayCommand<object?> ToggleTabsCommand { get; }
    public RelayCommand<object?> PreviousTabsCommand { get; }
    public RelayCommand<object?> NextTabsCommand { get; }
    public RelayCommand ToggleFirewallCommand { get; }
    public RelayCommand ScanNetworkCommand { get; }
    public RelayCommand RunPortScanCommand { get; }
    public RelayCommand CancelPortScanCommand { get; }
    public RelayCommand<object?> UsePortPresetCommand { get; }
    public RelayCommand<object?> ScanDevicePortsCommand { get; }
    public RelayCommand ScanWifiCommand { get; }
    public RelayCommand ScanBluetoothCommand { get; }
    public RelayCommand CancelBluetoothCommand { get; }
    public RelayCommand FindLocationCommand { get; }
    public RelayCommand ScanUpnpCommand { get; }

    public RelayCommand SaveApiKeyCommand { get; }
    public RelayCommand ClearApiKeyCommand { get; }

    public RelayCommand<object?> SelectProtocolFilterCommand { get; }

    /// <summary>Master switch for every DoorNet firewall rule.</summary>
    public bool IsFirewallEnabled => _firewall.IsEnabled;

    public string FirewallStateText => IsFirewallEnabled ? "Firewall ON" : "Firewall OFF";

    public string FirewallTooltip => IsFirewallEnabled
        ? "DoorNet firewall rules are active. Click to suspend all of them."
        : "DoorNet firewall rules are suspended. Click to enable them.";

    /// <summary>Raised after the palette changes so the window can restyle its native chrome.</summary>
    public event EventHandler? ThemeChanged;

    /// <summary>Raised when a device row asks to move to the Port scan section.</summary>
    public event EventHandler? PortScanRequested;

    public string ThemeGlyph => _theme == AppTheme.Dark ? "\uE706" : "\uE708";

    public string ThemeTooltip => _theme == AppTheme.Dark ? "Switch to light theme" : "Switch to dark theme";

    /// <summary>True when the process is not elevated and can offer a UAC relaunch.</summary>
    public bool CanOfferElevation { get; }

    public string DownValue { get => _downValue; private set => SetProperty(ref _downValue, value); }
    public string DownUnit { get => _downUnit; private set => SetProperty(ref _downUnit, value); }
    public string UpValue { get => _upValue; private set => SetProperty(ref _upValue, value); }
    public string UpUnit { get => _upUnit; private set => SetProperty(ref _upUnit, value); }
    public string TotalValue { get => _totalValue; private set => SetProperty(ref _totalValue, value); }
    public string TotalUnit { get => _totalUnit; private set => SetProperty(ref _totalUnit, value); }
    public string DownPeakText { get => _downPeakText; private set => SetProperty(ref _downPeakText, value); }
    public string UpPeakText { get => _upPeakText; private set => SetProperty(ref _upPeakText, value); }
    public string SessionSplitText { get => _sessionSplitText; private set => SetProperty(ref _sessionSplitText, value); }
    public string AdapterSummary { get => _adapterSummary; private set => SetProperty(ref _adapterSummary, value); }
    public string StatusText { get => _statusText; private set => SetProperty(ref _statusText, value); }
    public string CaptureButtonLabel { get => _captureButtonLabel; private set => SetProperty(ref _captureButtonLabel, value); }

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (!SetProperty(ref _isScanning, value))
                return;

            OnPropertyChanged(nameof(ScanButtonText));
            OnPropertyChanged(nameof(ScanButtonEnabled));
        }
    }

    public string ScanButtonText => IsScanning ? "Scanning…" : "Scan network";
    public bool ScanButtonEnabled => !IsScanning;
    public string ScannerStatusText { get => _scannerStatus; private set => SetProperty(ref _scannerStatus, value); }
    public string ScannerSubnetText { get => _scannerSubnet; private set => SetProperty(ref _scannerSubnet, value); }
    public string ScannerSummaryText { get => _scannerSummary; private set => SetProperty(ref _scannerSummary, value); }
    public bool HasScanResults => ScanDevices.Count > 0;

    public string PortScanHost
    {
        get => _portScanHost;
        set => SetProperty(ref _portScanHost, value);
    }

    public string PortScanSpec
    {
        get => _portScanSpec;
        set => SetProperty(ref _portScanSpec, value);
    }

    public bool IsPortScanning
    {
        get => _isPortScanning;
        private set
        {
            if (!SetProperty(ref _isPortScanning, value))
                return;

            OnPropertyChanged(nameof(PortScanButtonText));
            OnPropertyChanged(nameof(PortScanButtonEnabled));
            OnPropertyChanged(nameof(ShowPortScanEmpty));
        }
    }

    public string PortScanButtonText => IsPortScanning ? "Scanning…" : "Scan ports";
    public bool PortScanButtonEnabled => !IsPortScanning;
    public string PortScanStatusText { get => _portScanStatus; private set => SetProperty(ref _portScanStatus, value); }
    public string PortScanSummaryText { get => _portScanSummary; private set => SetProperty(ref _portScanSummary, value); }
    public string PortScanTargetText { get => _portScanTarget; private set => SetProperty(ref _portScanTarget, value); }
    public string PortScanEmptyTitle { get => _portScanEmptyTitle; private set => SetProperty(ref _portScanEmptyTitle, value); }
    public string PortScanEmptyText { get => _portScanEmptyText; private set => SetProperty(ref _portScanEmptyText, value); }
    public bool HasPortScanResults => PortScanResults.Count > 0;
    public bool ShowPortScanEmpty => !HasPortScanResults;

    public bool IsWifiScanning
    {
        get => _isWifiScanning;
        private set
        {
            if (!SetProperty(ref _isWifiScanning, value))
                return;

            OnPropertyChanged(nameof(WifiScanButtonText));
            OnPropertyChanged(nameof(WifiScanButtonEnabled));
            OnPropertyChanged(nameof(ShowWifiEmpty));
        }
    }

    public string WifiScanButtonText => IsWifiScanning ? "Scanning…" : "Scan Wi-Fi";
    public bool WifiScanButtonEnabled => !IsWifiScanning;
    public string WifiStatusText { get => _wifiStatus; private set => SetProperty(ref _wifiStatus, value); }
    public string WifiSummaryText { get => _wifiSummary; private set => SetProperty(ref _wifiSummary, value); }
    public string WifiInterfaceText { get => _wifiInterface; private set => SetProperty(ref _wifiInterface, value); }
    public string WifiEmptyTitle { get => _wifiEmptyTitle; private set => SetProperty(ref _wifiEmptyTitle, value); }
    public string WifiEmptyText { get => _wifiEmptyText; private set => SetProperty(ref _wifiEmptyText, value); }
    public bool HasWifiResults => WifiNetworks.Count > 0;
    public bool ShowWifiEmpty => !HasWifiResults;

    public bool IsBluetoothScanning
    {
        get => _isBluetoothScanning;
        private set
        {
            if (!SetProperty(ref _isBluetoothScanning, value))
                return;

            OnPropertyChanged(nameof(BluetoothScanButtonText));
            OnPropertyChanged(nameof(BluetoothScanButtonEnabled));
            OnPropertyChanged(nameof(ShowBluetoothEmpty));
        }
    }

    public string BluetoothScanButtonText => IsBluetoothScanning ? "Listening…" : "Scan Bluetooth";
    public bool BluetoothScanButtonEnabled => !IsBluetoothScanning;
    public string BluetoothStatusText { get => _bluetoothStatus; private set => SetProperty(ref _bluetoothStatus, value); }
    public string BluetoothSummaryText { get => _bluetoothSummary; private set => SetProperty(ref _bluetoothSummary, value); }
    public string BluetoothEmptyTitle { get => _bluetoothEmptyTitle; private set => SetProperty(ref _bluetoothEmptyTitle, value); }
    public string BluetoothEmptyText { get => _bluetoothEmptyText; private set => SetProperty(ref _bluetoothEmptyText, value); }
    public bool HasBluetoothResults => BluetoothDevices.Count > 0;
    public bool ShowBluetoothEmpty => !HasBluetoothResults;

    public bool IsLocating
    {
        get => _isLocating;
        private set
        {
            if (!SetProperty(ref _isLocating, value))
                return;

            OnPropertyChanged(nameof(FindLocationButtonText));
            OnPropertyChanged(nameof(FindLocationButtonEnabled));
        }
    }

    public string FindLocationButtonText => IsLocating ? "Locating…" : "Find location";
    public bool FindLocationButtonEnabled => !IsLocating;
    public string LocationStatusText { get => _locationStatus; private set => SetProperty(ref _locationStatus, value); }
    public string LocationCoordinatesText { get => _locationCoordinates; private set => SetProperty(ref _locationCoordinates, value); }
    public string LocationAccuracyText { get => _locationAccuracy; private set => SetProperty(ref _locationAccuracy, value); }
    public string LocationAltitudeText { get => _locationAltitude; private set => SetProperty(ref _locationAltitude, value); }
    public string LocationSpeedText { get => _locationSpeed; private set => SetProperty(ref _locationSpeed, value); }
    public string LocationHeadingText { get => _locationHeading; private set => SetProperty(ref _locationHeading, value); }
    public string LocationAddressText { get => _locationAddress; private set => SetProperty(ref _locationAddress, value); }
    public string LocationSourceText { get => _locationSource; private set => SetProperty(ref _locationSource, value); }
    public string LocationCityText { get => _locationCity; private set => SetProperty(ref _locationCity, value); }
    public string LocationNetworkText { get => _locationNetwork; private set => SetProperty(ref _locationNetwork, value); }
    public string LocationUpdatedText { get => _locationUpdated; private set => SetProperty(ref _locationUpdated, value); }
    public string LocationNoteText { get => _locationNote; private set => SetProperty(ref _locationNote, value); }
    public string LocationInsightsStatusText { get => _locationInsightsStatus; private set => SetProperty(ref _locationInsightsStatus, value); }
    public string LocationNearbySummaryText { get => _locationNearbySummary; private set => SetProperty(ref _locationNearbySummary, value); }
    public IReadOnlyList<NearbyPlace> NearbyMapPlaces { get => _nearbyMapPlaces; private set => SetProperty(ref _nearbyMapPlaces, value); }
    public bool IsApproximateLocation { get => _isApproximateLocation; private set => SetProperty(ref _isApproximateLocation, value); }
    public double LocationLatitude { get => _locationLatitude; private set => SetProperty(ref _locationLatitude, value); }
    public double LocationLongitude { get => _locationLongitude; private set => SetProperty(ref _locationLongitude, value); }
    public bool HasLocationFix { get => _hasLocationFix; private set => SetProperty(ref _hasLocationFix, value); }
    public IReadOnlyList<GeoMarker> LocationMapMarkers
    {
        get => _locationMapMarkers;
        private set => SetProperty(ref _locationMapMarkers, value);
    }

    public bool IsUpnpScanning
    {
        get => _isUpnpScanning;
        private set
        {
            if (!SetProperty(ref _isUpnpScanning, value))
                return;

            OnPropertyChanged(nameof(UpnpScanButtonText));
            OnPropertyChanged(nameof(UpnpScanButtonEnabled));
            OnPropertyChanged(nameof(ShowUpnpEmpty));
        }
    }

    public string UpnpScanButtonText => IsUpnpScanning ? "Scanning…" : "Scan UPnP";
    public bool UpnpScanButtonEnabled => !IsUpnpScanning;
    public string UpnpStatusText { get => _upnpStatus; private set => SetProperty(ref _upnpStatus, value); }
    public string UpnpSummaryText { get => _upnpSummary; private set => SetProperty(ref _upnpSummary, value); }
    public string UpnpEmptyTitle { get => _upnpEmptyTitle; private set => SetProperty(ref _upnpEmptyTitle, value); }
    public string UpnpEmptyText { get => _upnpEmptyText; private set => SetProperty(ref _upnpEmptyText, value); }
    public bool HasUpnpResults => UpnpDevices.Count > 0;
    public bool ShowUpnpEmpty => !HasUpnpResults;

    /// <summary>Header label carries the event count so alerts are visible from any tab.</summary>
    public string AlertsTabLabel => AlertEvents.Count is var count and > 0
        ? $"Alerts ({count})"
        : "Alerts";

    /// <summary>Summary line for the Traffic tab.</summary>
    public string TrafficSummary
    {
        get => _trafficSummary;
        private set => SetProperty(ref _trafficSummary, value);
    }

    public string IcmpSummary
    {
        get => _icmpSummary;
        private set => SetProperty(ref _icmpSummary, value);
    }

    public bool HasTraffic => _allTraffic.Count > 0;

    /// <summary>Text on the Traffic filter button, e.g. "Filter: All (348)".</summary>
    public string ProtocolFilterLabel
    {
        get
        {
            var option = ProtocolFilters.FirstOrDefault(item => item.Key == _selectedFilterKey)
                         ?? ProtocolFilters.FirstOrDefault();

            return option is null ? "Filter: All" : $"Filter: {option.Display}";
        }
    }



    public string UrlScanSummary
    {
        get => _urlScanSummary;
        private set => SetProperty(ref _urlScanSummary, value);
    }

    public string AlertsSummary
    {
        get
        {
            var monitors = AlertEvents.Count(alert => alert.Monitor is not null);
            var apps = AlertEvents.Count(alert => alert.IsApp);
            var blocked = AlertEvents.Count - apps - monitors;

            return (blocked, apps, monitors) switch
            {
                (0, 0, 0) => "No app, blocked-site or monitor events.",
                (var sites, 0, 0) => $"{sites} blocked-site attempt(s)",
                (0, var newApps, 0) => $"{newApps} app(s) went online for the first time",
                (0, 0, var watched) => $"{watched} security-monitor event(s)",
                var (sites2, newApps2, watched2) =>
                    $"{newApps2} app · {sites2} blocked · {watched2} monitor event(s)"
            };
        }
    }

    public int AnalyzedUrlCount { get => _analyzedUrlCount; private set => SetProperty(ref _analyzedUrlCount, value); }

    public int SuspiciousUrlCount { get => _suspiciousUrlCount; private set => SetProperty(ref _suspiciousUrlCount, value); }

    /// <summary>VirusTotal state: configured (with a masked key) or the reason it is not.</summary>
    public string ReputationStatusText => _reputation.StatusText;

    /// <summary>Text the user types into the app's key field; cleared after saving.</summary>
    public string ApiKeyInput { get => _apiKeyInput; set => SetProperty(ref _apiKeyInput, value); }

    public string LocalNetworkName => _localNetwork?.NetworkName ?? "Detecting…";

    public string LocalNetworkDetail => _localNetwork is { } network
        ? string.Join(" · ", new[] { network.ConnectionType, network.WifiDetails.Length > 0 ? network.WifiDetails : network.LinkSpeed }
            .Where(part => !string.IsNullOrWhiteSpace(part)))
        : string.Empty;

    public string LocalRouterText => _localNetwork?.Gateway ?? "—";

    public string LocalRouterDetail => _localNetwork is { } network
        ? $"subnet {network.Subnet} · DNS {network.DnsServers}"
        : "—";

    public string LocalHostText => _localNetwork?.HostName ?? Environment.MachineName;

    public string LocalHostDetail => _localNetwork is { } network
        ? $"{network.OsVersion} · {network.LocalAddress} · {network.MacAddress}"
        : Environment.OSVersion.VersionString;

    public string LocalPublicIpText => _selfGeo?.Address ?? "—";

    public string LocalIspText
    {
        get
        {
            if (_selfGeo is not { } geo)
                return "Looking up…";

            var parts = new[] { geo.NetworkText, geo.LocationText }
                .Where(part => !string.IsNullOrWhiteSpace(part));

            var text = string.Join(" · ", parts);
            return text.Length > 0 ? text : "—";
        }
    }

    public string LocalDnsText => _localNetwork?.DnsServers ?? "—";
    public string ElevationNote { get; }
    public string PerAppNote { get; }

    /// <summary>True when the app is unelevated, so per-app meters can be enabled by UAC.</summary>
    public bool ShowEnableMeters => !_perAppSource.IsAvailable && !Environment.IsPrivilegedProcess;
    public string VersionText => "DoorNet 0.1 · skeleton";

    public int ConnectionCount { get => _connectionCount; private set => SetProperty(ref _connectionCount, value); }
    public int AppCount { get => _appCount; private set => SetProperty(ref _appCount, value); }

    public IReadOnlyList<ThroughputPoint> ChartPoints
    {
        get => _chartPoints;
        private set => SetProperty(ref _chartPoints, value);
    }

    public IReadOnlyList<GeoMarker> MapMarkers
    {
        get => _mapMarkers;
        private set => SetProperty(ref _mapMarkers, value);
    }

    public string RemoteHostCountText => $"{_remoteGeo.Count} located";

    public bool IsCapturing
    {
        get => _isCapturing;
        private set
        {
            if (SetProperty(ref _isCapturing, value))
                OnPropertyChanged(nameof(CaptureButtonLabel));
        }
    }

    /// <summary>True when both directions are at zero, so the tiles can show the idle tone.</summary>
    public bool IsNetworkIdle
    {
        get => _isNetworkIdle;
        private set => SetProperty(ref _isNetworkIdle, value);
    }

    public string? LastError
    {
        get => _lastError;
        private set
        {
            if (SetProperty(ref _lastError, value))
                OnPropertyChanged(nameof(HasError));
        }
    }

    public bool HasError => !string.IsNullOrEmpty(_lastError);

    private async Task TickAsync()
    {
        if (_tickRunning || !_isCapturing || _disposed)
            return;

        _tickRunning = true;
        try
        {
            var now = DateTimeOffset.Now;
            _intervalSeconds = Math.Clamp((now - _lastTickAt).TotalSeconds, 0.25, 5);
            _lastTickAt = now;

            // Both calls touch the OS and can take tens of milliseconds on a busy machine;
            // keep them off the UI thread and run them together so the tick waits for the
            // slower one, not their sum.
            var countersTask = Task.Run(_throughputSource.ReadCounters);
            var connectionsTask = Task.Run(_connectionSource.Snapshot);
            await Task.WhenAll(countersTask, connectionsTask);
            var counters = await countersTask;
            var connections = await connectionsTask;

            if (_disposed || !_isCapturing)
                return;

            var reading = _sampler.Sample(counters, now);
            ApplyReading(reading, now);
            ApplyConnections(connections);
            LastError = null;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            StatusText = "Error";
        }
        finally
        {
            _tickRunning = false;
        }
    }

    private void ApplyReading(ThroughputReading reading, DateTimeOffset now)
    {
        var (downValue, downUnit) = ByteFormatter.SplitRate(reading.DownloadBytesPerSecond);
        DownValue = downValue;
        DownUnit = downUnit;

        var (upValue, upUnit) = ByteFormatter.SplitRate(reading.UploadBytesPerSecond);
        UpValue = upValue;
        UpUnit = upUnit;

        IsNetworkIdle = reading.DownloadBytesPerSecond < 1 && reading.UploadBytesPerSecond < 1;

        var sessionBytes = reading.SessionBytesReceived + reading.SessionBytesSent;
        var (totalValue, totalUnit) = ByteFormatter.SplitBytes(sessionBytes);
        TotalValue = totalValue;
        TotalUnit = totalUnit;

        _peakDown = Math.Max(_peakDown, reading.DownloadBytesPerSecond);
        _peakUp = Math.Max(_peakUp, reading.UploadBytesPerSecond);
        DownPeakText = $"peak {ByteFormatter.FormatRate(_peakDown)}";
        UpPeakText = $"peak {ByteFormatter.FormatRate(_peakUp)}";

        SessionSplitText =
            $"↓ {ByteFormatter.FormatBytes(reading.SessionBytesReceived)}   ↑ {ByteFormatter.FormatBytes(reading.SessionBytesSent)}";

        AdapterSummary = reading.AdapterSummary;

        _history.Add(new ThroughputPoint(now, reading.DownloadBytesPerSecond, reading.UploadBytesPerSecond));
        ChartPoints = _history.ToArray();
    }

    private void ApplyConnections(IReadOnlyList<ConnectionInfo> connections)
    {
        ConnectionCount = connections.Count;

        var traffic = _perAppSource.Drain();
        var aggregated = AppUsageAggregator.Aggregate(connections, traffic);

        // DoorNet is an application on this machine like any other: list it even while it has
        // no sockets of its own, instead of letting it appear only during its own requests.
        aggregated = IncludeSelf(aggregated);

        var showMeters = _perAppSource.IsAvailable;

        if (showMeters)
        {
            var now = DateTime.UtcNow;
            foreach (var app in aggregated)
                _usageTotals.Add(app, now);

            _usageTotals.Prune(now, TimeSpan.FromMinutes(10));
        }

        BuildConnectionGroups(connections);
        BuildAppGroups(aggregated, showMeters);
        MergeTraffic(connections, rebuild: true);
        QueueGeolocation(connections);
    }

    private void QueueGeolocation(IReadOnlyList<ConnectionInfo> connections)
    {
        if (_geoPending.Count >= 3 || _remoteGeo.Count >= 1000)
            return;

        foreach (var connection in connections)
        {
            if (connection.RemotePort == 0)
                continue;

            var address = connection.RemoteAddress;
            if (string.IsNullOrEmpty(address)
                || _remoteGeo.ContainsKey(address)
                || _geoPending.Contains(address)
                || _geoFailed.Contains(address)
                || !GeoLocator.IsPublicAddress(address))
            {
                continue;
            }

            _geoPending.Add(address);
            _ = LocateRemoteAsync(address);

            if (_geoPending.Count >= 3)
                break;
        }
    }

    private async Task LocateRemoteAsync(string address)
    {
        try
        {
            var point = await _geo.LocateAsync(address).ConfigureAwait(false);

            await Application.Current.Dispatcher.InvokeAsync(() =>
            {
                if (point is { } geo)
                    _remoteGeo[address] = geo;
                else
                    MarkGeoFailed(address);

                RebuildMarkers();
            });
        }
        catch (Exception)
        {
            MarkGeoFailed(address);
        }
        finally
        {
            _geoPending.Remove(address);
        }
    }

    private void MarkGeoFailed(string address)
    {
        if (_geoFailed.Count < 2000)
            _geoFailed.Add(address);
    }

    private async Task LocateSelfAsync()
    {
        try
        {
            var point = await _geo.LocateSelfAsync().ConfigureAwait(false);
            if (point is not { } geo)
                return;

            await Application.Current.Dispatcher.InvokeAsync(() =>
            {
                _selfGeo = geo;
                OnPropertyChanged(nameof(LocalPublicIpText));
                OnPropertyChanged(nameof(LocalIspText));
                RebuildMarkers();
            });
        }
        catch (Exception)
        {
            // Geolocation is best-effort; the map simply shows no "mine" dot.
        }
    }

    private async Task ProbeTabsLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                var tabs = await Task.Run(BrowserTabsProbe.Probe, cancellationToken).ConfigureAwait(false);

                await Application.Current.Dispatcher.InvokeAsync(() =>
                {
                    _browserTabs = tabs;
                    AnalyzeBrowserUrls(tabs);
                });
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception)
            {
                // UI Automation can fail for a browser window mid-navigation; try again later.
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(4), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private void RebuildMarkers()
    {
        var markers = new List<GeoMarker>(_remoteGeo.Count + 1);

        if (_selfGeo is { } self)
        {
            var publicIp = string.IsNullOrWhiteSpace(self.Address) ? "Mine" : self.Address;
            var local = _localNetwork is { } network && !string.IsNullOrWhiteSpace(network.LocalAddress)
                ? $"LAN {network.LocalAddress}"
                : null;

            markers.Add(new GeoMarker(
                self.Latitude,
                self.Longitude,
                IsLocal: true,
                publicIp,
                self.City,
                self.Country,
                local));
        }

        foreach (var (address, point) in _remoteGeo.Take(300))
            markers.Add(new GeoMarker(point.Latitude, point.Longitude, IsLocal: false, address, point.City, point.Country));

        MapMarkers = markers;
        OnPropertyChanged(nameof(RemoteHostCountText));
    }

    private void BuildAppGroups(IReadOnlyList<AppUsage> aggregated, bool showMeters)
    {
        var summaries = aggregated
            .GroupBy(AppKey, StringComparer.OrdinalIgnoreCase)
            .Select(group =>
            {
                var apps = group.ToList();
                var (totalDown, totalUp) = GroupTotals(apps);

                return new AppSummary(
                    group.Key,
                    MostCommonName(apps),
                    apps.Select(a => a.ExecutablePath).FirstOrDefault(p => !string.IsNullOrEmpty(p)),
                    apps,
                    apps.Sum(a => a.BytesReceived) / _intervalSeconds,
                    apps.Sum(a => a.BytesSent) / _intervalSeconds,
                    totalDown,
                    totalUp,
                    apps.Sum(a => a.ConnectionCount),
                    apps.Sum(a => a.ActiveConnectionCount),
                    apps.Sum(a => a.RemoteHostCount));
            })
            .ToList();

        var maxDownload = summaries.Count == 0 ? 0 : summaries.Max(s => s.Download);
        var maxUpload = summaries.Count == 0 ? 0 : summaries.Max(s => s.Upload);

        var ordered = showMeters
            ? summaries
                .OrderByDescending(s => s.TotalDown + s.TotalUp)
                .ThenByDescending(s => s.Download + s.Upload)
            : summaries
                .OrderByDescending(s => s.Active)
                .ThenByDescending(s => s.Sockets);

        var apps = ordered
            .ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .Select(s => ToAppRow(
                s,
                maxDownload,
                maxUpload,
                showMeters,
                _expanded.Contains("app|" + s.Key)))
            .ToList();

        RowSync.Apply(Apps, apps, r => r.GroupKey);
        AppCount = apps.Count;
    }

    /// <summary>Adds this process to the app list when the socket tables do not mention it.</summary>
    private static IReadOnlyList<AppUsage> IncludeSelf(IReadOnlyList<AppUsage> apps)    {
        if (apps.Any(app => app.ProcessId == Environment.ProcessId))
            return apps;

        var path = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(path))
            return apps;

        var rows = new List<AppUsage>(apps.Count + 1);
        rows.AddRange(apps);
        rows.Add(new AppUsage
        {
            ProcessId = Environment.ProcessId,
            ProcessName = Path.GetFileNameWithoutExtension(path),
            ExecutablePath = path
        });

        return rows;
    }


    private void BuildConnectionGroups(IReadOnlyList<ConnectionInfo> connections)    {
        var groups = connections
            .Where(c => c.RemotePort != 0 || c.IsListening)
            .GroupBy(AppKey, StringComparer.OrdinalIgnoreCase)
            .Select(group => new { Key = group.Key, Items = group.ToList() })
            .OrderByDescending(g => g.Items.Count)
            .ThenBy(g => g.Items[0].ProcessName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var rows = new List<ConnectionGroupRow>(groups.Count);

        foreach (var group in groups)
        {
            var first = group.Items[0];
            var established = group.Items.Count(c => c.State is "Established" or "Open");
            var protocols = group.Items.Select(c => c.ProtocolLabel).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var localCount = group.Items.Select(c => c.LocalEndpoint).Distinct(StringComparer.Ordinal).Count();
            var remoteCount = group.Items.Where(c => c.RemotePort != 0)
                .Select(c => c.RemoteEndpoint)
                .Distinct(StringComparer.Ordinal)
                .Count();

            rows.Add(new ConnectionGroupRow(
                group.Key,
                first.ProcessName,
                InitialOf(first.ProcessName),
                AccentPalette.For(first.ProcessName),
                AppIcons.ForProcess(first.ExecutablePath, first.ProcessName),
                $"{group.Items.Count} {(group.Items.Count == 1 ? "conn" : "conns")}",
                _expanded.Contains("conn|" + group.Key),
                group.Items.Take(MaxConnectionRows).Select(ToRow).ToList(),
                first.ExecutablePath ?? $"PID {first.ProcessId}",
                protocols.Count switch
                {
                    0 => "\u2014",
                    1 => protocols[0],
                    _ => string.Join("/", protocols)
                },
                $"{localCount} {(localCount == 1 ? "endpoint" : "endpoints")}",
                remoteCount == 0 ? "\u2014" : $"{remoteCount} {(remoteCount == 1 ? "host" : "hosts")}",
                $"{established} active",
                established > 0 ? ConnectionRow.LiveBrush : ConnectionRow.IdleBrush));
        }

        RowSync.Apply(Connections, rows, r => r.GroupKey);
    }

    private (long Down, long Up) GroupTotals(IReadOnlyList<AppUsage> apps)
    {
        long down = 0;
        long up = 0;

        foreach (var app in apps)
        {
            var (d, u) = _usageTotals.Get(app.ProcessId, app.ProcessName);
            down += d;
            up += u;
        }

        return (down, up);
    }

    private static string AppKey(AppUsage app) =>
        string.IsNullOrEmpty(app.ExecutablePath)
            ? "name:" + app.ProcessName.ToLowerInvariant()
            : "path:" + app.ExecutablePath.ToLowerInvariant();

    private static string AppKey(ConnectionInfo connection) =>
        string.IsNullOrEmpty(connection.ExecutablePath)
            ? "name:" + connection.ProcessName.ToLowerInvariant()
            : "path:" + connection.ExecutablePath.ToLowerInvariant();

    private static string MostCommonName(IReadOnlyList<AppUsage> apps) =>
        apps.GroupBy(a => a.ProcessName)
            .OrderByDescending(g => g.Count())
            .Select(g => g.Key)
            .FirstOrDefault() ?? "Unknown";

    private static string InitialOf(string name) =>
        string.IsNullOrWhiteSpace(name) ? "?" : char.ToUpperInvariant(name[0]).ToString();

    private ConnectionRow ToRow(ConnectionInfo connection) =>
        new(
            connection.Key,
            connection.ProcessName,
            connection.ProtocolLabel,
            connection.LocalEndpoint,
            connection.RemoteEndpoint,
            connection.State,
            BrushForState(connection.State),
            AppIcons.ForProcess(connection.ExecutablePath, connection.ProcessName),
            connection.ExecutablePath,
            TooltipFor(connection.ExecutablePath, connection.ProcessId));

    private static string TooltipFor(string? executablePath, int processId) =>
        executablePath ?? $"PID {processId}";

    private AppRow ToAppRow(
        AppSummary summary,
        double maxDownload,
        double maxUpload,
        bool showMeters,
        bool expanded)
    {
        var downloadIdle = showMeters && summary.Download < 1;
        var uploadIdle = showMeters && summary.Upload < 1;

        var downloadText = !showMeters
            ? "\u2014"
            : downloadIdle ? "0" : ByteFormatter.FormatRate(summary.Download);

        var uploadText = !showMeters
            ? "\u2014"
            : uploadIdle ? "0" : ByteFormatter.FormatRate(summary.Upload);

        var socketWord = summary.Sockets == 1 ? "socket" : "sockets";
        var hostWord = summary.Hosts == 1 ? "host" : "hosts";

        var detail = summary.Active > 0
            ? $"{summary.Active} active \u00B7 {summary.Hosts} {hostWord} \u00B7 {summary.Sockets} {socketWord}"
            : summary.Sockets > 0
                ? "No active outbound sockets"
                : "Traffic only \u00B7 sockets closed";

        BrowserTabInfo? tabs = null;

        if (!string.IsNullOrEmpty(summary.Path))
        {
            var exe = Path.GetFileNameWithoutExtension(summary.Path);
            _browserTabs.TryGetValue(exe, out tabs);
        }

        if (tabs is { Count: > 0 })
            detail += $" \u00B7 {tabs.Count} tabs";

        var allTabs = tabs?.Titles ?? Array.Empty<string>();
        var tabsKey = "tabs|" + summary.Key;
        var tabsExpanded = _tabsExpanded.Contains(tabsKey);
        var page = Pager.ClampPage(
            _tabPages.TryGetValue(tabsKey, out var storedPage) ? storedPage : 0,
            allTabs.Count,
            TabPageSize);
        var visibleTabs = Pager.Slice(allTabs, page, TabPageSize);
        var tabsPageText = Pager.RangeText(page, allTabs.Count, TabPageSize);
        var pageCount = Pager.PageCount(allTabs.Count, TabPageSize);

        var processes = summary.Apps
            .OrderByDescending(a => a.BytesReceived + a.BytesSent)
            .Select(a =>
            {
                var (d, u) = _usageTotals.Get(a.ProcessId, a.ProcessName);
                return new AppProcessRow(
                    a.ProcessId,
                    a.ProcessName,
                    $"PID {a.ProcessId}",
                    $"{a.ConnectionCount} {(a.ConnectionCount == 1 ? "socket" : "sockets")} \u00B7 {a.ActiveConnectionCount} active",
                    showMeters ? ByteFormatter.FormatRate(a.BytesReceived / _intervalSeconds) : "\u2014",
                    showMeters ? ByteFormatter.FormatRate(a.BytesSent / _intervalSeconds) : "\u2014",
                    showMeters ? ByteFormatter.FormatBytes(d + u) : "\u2014",
                    AppIcons.ForProcess(a.ExecutablePath, a.ProcessName));
            })
            .ToList();

        return new AppRow(
            summary.Key,
            summary.Name,
            InitialOf(summary.Name),
            AccentPalette.For(summary.Name),
            AppIcons.ForProcess(summary.Path, summary.Name),
            detail,
            downloadText,
            uploadText,
            showMeters ? ByteFormatter.FormatBytes(summary.TotalDown) : "\u2014",
            showMeters ? ByteFormatter.FormatBytes(summary.TotalUp) : "\u2014",
            MeterMath.Scale(summary.Download, maxDownload),
            MeterMath.Scale(summary.Upload, maxUpload),
            downloadIdle,
            uploadIdle,
            showMeters,
            summary.Path,
            _firewall.IsBlocked(summary.Path, FirewallDirection.In),
            _firewall.IsBlocked(summary.Path, FirewallDirection.Out),
            expanded,
            processes,
            allTabs,
            tabsExpanded,
            visibleTabs,
            tabsPageText,
            pageCount > 1,
            page > 0,
            page < pageCount - 1,
            string.IsNullOrWhiteSpace(summary.Path)
                ? $"PID {summary.Apps[0].ProcessId}"
                : $"{summary.Path}\n{AppInfo.Cached(summary.Path)}".TrimEnd());
    }

    private sealed record AppSummary(
        string Key,
        string Name,
        string? Path,
        IReadOnlyList<AppUsage> Apps,
        double Download,
        double Upload,
        long TotalDown,
        long TotalUp,
        int Sockets,
        int Active,
        int Hosts);

    private static int StatePriority(string state) => state switch
    {
        "Established" => 0,
        "Open" => 1,
        "SynSent" or "SynReceived" => 2,
        "Listen" => 3,
        "TimeWait" or "CloseWait" or "FinWait1" or "FinWait2" or "LastAck" or "Closing" => 4,
        _ => 5
    };

    private static System.Windows.Media.Brush BrushForState(string state) => state switch
    {
        "Established" or "Open" => ConnectionRow.LiveBrush,
        "Listen" => ConnectionRow.ListenBrush,
        "SynSent" or "SynReceived" => ConnectionRow.ClosingBrush,
        _ => ConnectionRow.IdleBrush
    };

    private void ToggleCapture()
    {
        IsCapturing = !IsCapturing;
        StatusText = IsCapturing ? "Live" : "Paused";

        if (IsCapturing)
            _ = TickAsync();
    }

    private void ToggleExpand(object? parameter)
    {
        var key = parameter switch
        {
            AppRow app => "app|" + app.GroupKey,
            ConnectionGroupRow connection => "conn|" + connection.GroupKey,
            _ => null
        };

        if (key is null)
            return;

        if (!_expanded.Add(key))
            _expanded.Remove(key);

        _ = TickAsync();
    }

    private void ToggleTabsSection(object? parameter)
    {
        if (parameter is not AppRow row)
            return;

        var key = "tabs|" + row.GroupKey;

        if (!_tabsExpanded.Add(key))
            _tabsExpanded.Remove(key);

        _ = TickAsync();
    }

    private void ChangeTabPage(object? parameter, int delta)
    {
        if (parameter is not AppRow row || row.Tabs.Count == 0)
            return;

        var key = "tabs|" + row.GroupKey;
        var page = Pager.ClampPage(
            (_tabPages.TryGetValue(key, out var stored) ? stored : 0) + delta,
            row.Tabs.Count,
            TabPageSize);

        _tabPages[key] = page;
        _ = TickAsync();
    }

    private void ToggleDirection(object? parameter, FirewallDirection direction)
    {
        var path = parameter switch
        {
            AppRow app => app.ExecutablePath,
            ConnectionRow connection => connection.ExecutablePath,
            _ => null
        };

        if (path is null)
        {
            MessageBox.Show(
                "DoorNet cannot read this process's executable path, so it cannot create a firewall rule for it.",
                "DoorNet firewall",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        if (!_firewall.IsAvailable)
        {
            var elevate = MessageBox.Show(
                $"{_firewall.UnavailableReason}\n\nRestart DoorNet with administrator rights now?",
                "DoorNet firewall",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (elevate == MessageBoxResult.Yes)
                RestartElevated();

            return;
        }

        if (!_firewall.IsEnabled)
        {
            MessageBox.Show(
                "The DoorNet firewall is off. Turn it on from the header, then change this application.",
                "DoorNet firewall",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        var blocked = _firewall.IsBlocked(path, direction);
        var result = _firewall.SetBlocked(path, direction, !blocked);

        if (!result.Succeeded)
        {
            MessageBox.Show(result.Message, "DoorNet firewall", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _ = TickAsync();
    }


    private void ToggleFirewall()
    {
        if (!_firewall.IsAvailable)
        {
            var elevate = MessageBox.Show(
                $"{_firewall.UnavailableReason}\n\nRestart DoorNet with administrator rights now?",
                "DoorNet firewall",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (elevate == MessageBoxResult.Yes)
                RestartElevated();

            return;
        }

        var result = _firewall.SetEnabled(!_firewall.IsEnabled);

        if (!result.Succeeded)
        {
            MessageBox.Show(result.Message, "DoorNet firewall", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        OnPropertyChanged(nameof(IsFirewallEnabled));
        OnPropertyChanged(nameof(FirewallStateText));
        OnPropertyChanged(nameof(FirewallTooltip));

        _ = TickAsync();
    }

    private void ToggleTheme()
    {
        _theme = _theme == AppTheme.Dark ? AppTheme.Light : AppTheme.Dark;
        ThemeManager.Apply(_theme);

        var settings = SettingsStore.Load();
        settings.Theme = _theme.ToString();
        SettingsStore.Save(settings);

        OnPropertyChanged(nameof(ThemeGlyph));
        OnPropertyChanged(nameof(ThemeTooltip));
        ThemeChanged?.Invoke(this, EventArgs.Empty);
    }

    private void RestartElevated()
    {
        var executable = Environment.ProcessPath;
        if (string.IsNullOrEmpty(executable) || _disposed)
            return;

        try
        {
            Process.Start(new ProcessStartInfo(executable)
            {
                UseShellExecute = true,
                Verb = "runas"
            });

            Application.Current.Shutdown();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            // UAC was dismissed or there is no interactive shell: stay running unelevated.
        }
    }

    private async Task EnrichVendorsAsync()
    {
        // Only registered (non-randomised) prefixes that the offline table does not know.
        var targets = ScanDevices
            .Where(row => row.Vendor == "Unknown vendor" && row.Mac != "—")
            .Where(row => !MacAddress.IsLocallyAdministered(row.Mac))
            .GroupBy(row => MacAddress.Prefix(row.Mac))
            .Select(group => group.First())
            .Take(16)
            .ToList();

        foreach (var target in targets)
        {
            var vendor = await _macVendors.LookupAsync(target.Mac).ConfigureAwait(true);
            if (string.IsNullOrWhiteSpace(vendor))
                continue;

            var prefix = MacAddress.Prefix(target.Mac);
            for (var i = 0; i < ScanDevices.Count; i++)
            {
                var row = ScanDevices[i];
                if (row.Vendor != "Unknown vendor" || MacAddress.Prefix(row.Mac) != prefix)
                    continue;

                ScanDevices[i] = row with
                {
                    Vendor = vendor,
                    Tooltip = row.Tooltip.Replace(
                        "Vendor Unknown vendor",
                        $"Vendor {vendor}",
                        StringComparison.Ordinal)
                };
            }
        }
    }

    private async Task EnrichBluetoothVendorsAsync()
    {
        // Randomised BLE addresses have no registered prefix, so only public addresses are
        // looked up; the scanner already labels those as "Randomized address".
        var targets = BluetoothDevices
            .Where(row => row.Vendor == "Unknown vendor")
            .GroupBy(row => MacAddress.Prefix(row.Address))
            .Select(group => group.First())
            .Take(16)
            .ToList();

        foreach (var target in targets)
        {
            var vendor = await _macVendors.LookupAsync(target.Address).ConfigureAwait(true);
            if (string.IsNullOrWhiteSpace(vendor))
                continue;

            var prefix = MacAddress.Prefix(target.Address);
            for (var i = 0; i < BluetoothDevices.Count; i++)
            {
                var row = BluetoothDevices[i];
                if (row.Vendor != "Unknown vendor" || MacAddress.Prefix(row.Address) != prefix)
                    continue;

                BluetoothDevices[i] = row with
                {
                    Vendor = vendor,
                    Tooltip = row.Tooltip.Replace(
                        "Vendor Unknown vendor",
                        $"Vendor {vendor}",
                        StringComparison.Ordinal)
                };
            }
        }
    }

    private async Task LoadLocalNetworkAsync()
    {
        try
        {
            var info = await Task.Run(LocalNetworkProbe.Read);
            if (info is null)
                return;

            _localNetwork = info;
            OnPropertyChanged(nameof(LocalNetworkName));
            OnPropertyChanged(nameof(LocalNetworkDetail));
            OnPropertyChanged(nameof(LocalRouterText));
            OnPropertyChanged(nameof(LocalRouterDetail));
            OnPropertyChanged(nameof(LocalHostText));
            OnPropertyChanged(nameof(LocalHostDetail));
            OnPropertyChanged(nameof(LocalDnsText));
            RebuildMarkers();

            // The router is the most useful first target; a fresh field starts there.
            if (string.IsNullOrWhiteSpace(PortScanHost))
            {
                PortScanHost = info.Gateway is { Length: > 0 } gateway && gateway != "—"
                    ? gateway
                    : info.LocalAddress;
            }
        }
        catch (Exception)
        {
            // Best effort: the local card keeps its placeholders.
        }
    }

    private async Task ScanNetworkAsync()
    {
        if (IsScanning)
            return;

        IsScanning = true;
        ScanDevices.Clear();
        OnPropertyChanged(nameof(HasScanResults));
        ScannerSummaryText = string.Empty;
        ScannerStatusText = "Starting scan…";
        _ = LoadLocalNetworkAsync();

        try
        {
            var progress = new Progress<ScanProgress>(report => ScannerStatusText = report.Message);
            var result = await Task.Run(() => _scanner.ScanAsync(progress)).ConfigureAwait(true);

            ScannerSubnetText = result.Subnet;
            foreach (var device in result.Devices)
                ScanDevices.Add(ToScannerRow(device));

            ScannerSummaryText = $"{result.Devices.Count} devices · {result.Devices.Count(d => d.IsActive)} active";
            ScannerStatusText = $"Last scan {DateTime.Now:HH:mm:ss} · {result.Duration.TotalSeconds:0.0} s";
            _ = EnrichVendorsAsync();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Net.NetworkInformation.NetworkInformationException)
        {
            ScannerStatusText = ex.Message;
        }
        catch (Exception ex)
        {
            ScannerStatusText = $"Scan failed: {ex.Message}";
        }
        finally
        {
            IsScanning = false;
            OnPropertyChanged(nameof(HasScanResults));
        }
    }

    private static ScannerRow ToScannerRow(LanDevice device) => new(
        device.KindText,
        ScannerRow.GlyphFor(device.Kind),
        device.Name,
        device.Address,
        string.IsNullOrEmpty(device.Mac) ? "—" : device.Mac,
        device.System,
        device.VendorText,
        device.PortsText,
        device.LatencyText,
        device.IsActive ? "Active" : "Idle",
        device.IsActive ? ScannerRow.ActiveBrush : ScannerRow.IdleBrush,
        device.IsActive,
        $"{device.KindText} · {device.System}\nIP {device.Address}\nMAC {(string.IsNullOrEmpty(device.Mac) ? "unknown" : device.Mac)}\nVendor {device.VendorText}\nOpen ports: {device.PortsText}\n{(device.IsActive ? $"Responding · {device.LatencyText}" : "Not responding (MAC known)")}");

    private void UsePortPreset(object? parameter)
    {
        if (parameter is string preset && preset.Length > 0)
            PortScanSpec = preset;
    }

    private void ScanDevicePorts(object? parameter)
    {
        if (parameter is not string address || address.Length == 0)
            return;

        if (IsPortScanning)
        {
            PortScanStatusText = "A scan is still running. Stop it before choosing another target.";
            PortScanRequested?.Invoke(this, EventArgs.Empty);
            return;
        }

        PortScanHost = address;
        PortScanTargetText = address;
        PortScanStatusText = $"Ready to scan {address}. Choose the ports and run the scan.";
        PortScanRequested?.Invoke(this, EventArgs.Empty);
    }

    private void CancelPortScan()
    {
        if (!IsPortScanning)
            return;

        _portScanCts?.Cancel();
        PortScanStatusText = "Cancelling…";
    }

    private async Task RunPortScanAsync()
    {
        if (IsPortScanning)
            return;

        var host = PortScanHost.Trim();
        if (host.Length == 0)
        {
            PortScanStatusText = "Enter a host name or IP address to scan.";
            return;
        }

        if (!PortSpec.TryParse(PortScanSpec, out var ports, out var error))
        {
            PortScanStatusText = error;
            return;
        }

        PortScanResults.Clear();
        OnPropertyChanged(nameof(HasPortScanResults));
        OnPropertyChanged(nameof(ShowPortScanEmpty));
        PortScanSummaryText = string.Empty;
        PortScanTargetText = host;
        PortScanStatusText = $"Resolving {host}…";
        PortScanEmptyTitle = "Scanning…";
        PortScanEmptyText = $"Probing {ports.Count} TCP ports on {host}.";
        IsPortScanning = true;

        _portScanCts = new CancellationTokenSource();

        try
        {
            var progress = new Progress<PortScanProgress>(report =>
                PortScanStatusText =
                    $"Probing {report.Total} ports · {report.Completed}/{report.Total} · {report.Open} open");

            var result = await Task.Run(
                    () => _portScanner.ScanAsync(host, ports, progress, _portScanCts.Token))
                .ConfigureAwait(true);

            PortScanTargetText = result.Address == host ? host : $"{host} · {result.Address}";

            foreach (var port in result.OpenPorts)
                PortScanResults.Add(ToPortScanRow(port));

            PortScanSummaryText =
                $"{result.OpenPorts.Count} open · {result.Closed} closed · {result.Filtered} filtered";
            PortScanStatusText =
                $"Last scan {DateTime.Now:HH:mm:ss} · {result.Duration.TotalSeconds:0.0} s · {result.Scanned} TCP ports";
            PortScanEmptyTitle = "No open ports";
            PortScanEmptyText = result.Scanned == 1
                ? $"The port answered as closed or filtered on {result.Address}."
                : $"All {result.Scanned} ports answered as closed or filtered on {result.Address}.";
        }
        catch (OperationCanceledException)
        {
            PortScanStatusText = "Scan cancelled.";
            PortScanEmptyTitle = "Scan cancelled";
            PortScanEmptyText = "No partial results were kept.";
        }
        catch (InvalidOperationException ex)
        {
            PortScanStatusText = ex.Message;
            PortScanEmptyTitle = "Could not scan";
            PortScanEmptyText = ex.Message;
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            PortScanStatusText = $"Scan failed: {ex.Message}";
            PortScanEmptyTitle = "Scan failed";
            PortScanEmptyText = ex.Message;
        }
        catch (Exception ex)
        {
            PortScanStatusText = $"Scan failed: {ex.Message}";
            PortScanEmptyTitle = "Scan failed";
            PortScanEmptyText = ex.Message;
        }
        finally
        {
            _portScanCts?.Dispose();
            _portScanCts = null;
            IsPortScanning = false;
            OnPropertyChanged(nameof(HasPortScanResults));
            OnPropertyChanged(nameof(ShowPortScanEmpty));
        }
    }

    private static PortScanRow ToPortScanRow(OpenPort port) => new(
        port.Port.ToString(CultureInfo.InvariantCulture),
        port.Service,
        "Open",
        PortScanRow.OpenBrush,
        $"{port.LatencyMs} ms",
        $"Port {port.Port} · {port.Service}\nTCP connect accepted in {port.LatencyMs} ms");

    private async Task ScanWifiAsync()
    {
        if (IsWifiScanning)
            return;

        WifiNetworks.Clear();
        OnPropertyChanged(nameof(HasWifiResults));
        OnPropertyChanged(nameof(ShowWifiEmpty));
        WifiSummaryText = string.Empty;
        WifiStatusText = "Scanning for Wi-Fi networks…";
        WifiEmptyTitle = "Scanning…";
        WifiEmptyText = "Reading access points from the wireless adapter.";
        IsWifiScanning = true;

        try
        {
            var result = await Task.Run(() => _wifiScanner.ScanAsync()).ConfigureAwait(true);

            foreach (var network in result.Networks)
                WifiNetworks.Add(ToWifiRow(network));

            var connected = result.Networks.Count(network => network.IsConnected);
            var fiveGhz = result.Networks.Count(network => network.Band == "5 GHz");
            var sixGhz = result.Networks.Count(network => network.Band == "6 GHz");

            WifiInterfaceText = result.ConnectedSsid.Length > 0
                ? $"{result.InterfaceName} · {result.State} · {result.ConnectedSsid}"
                : $"{result.InterfaceName} · {result.State}";

            WifiSummaryText = result.Networks.Count == 0
                ? string.Empty
                : $"{result.Networks.Count} BSSIDs · {connected} connected · {fiveGhz + sixGhz} on 5/6 GHz";

            WifiStatusText = result.Note
                ?? $"Last scan {DateTime.Now:HH:mm:ss} · {result.Duration.TotalSeconds:0.0} s";
            WifiEmptyTitle = "No Wi-Fi networks";
            WifiEmptyText = result.Note ?? "No wireless networks are currently visible.";
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException)
        {
            WifiStatusText = ex.Message;
            WifiEmptyTitle = "Wi-Fi scan failed";
            WifiEmptyText = ex.Message;
        }
        catch (Exception ex)
        {
            WifiStatusText = $"Wi-Fi scan failed: {ex.Message}";
            WifiEmptyTitle = "Wi-Fi scan failed";
            WifiEmptyText = ex.Message;
        }
        finally
        {
            IsWifiScanning = false;
            OnPropertyChanged(nameof(HasWifiResults));
            OnPropertyChanged(nameof(ShowWifiEmpty));
        }
    }

    private static WifiRow ToWifiRow(WifiNetwork network) => new(
        network.Ssid,
        network.Bssid,
        network.SignalPercent,
        $"{network.SignalPercent}%",
        WifiRow.SignalBrushFor(network.SignalPercent),
        network.Channel > 0 ? $"{network.Channel} · {network.Band}" : "—",
        network.SecurityText,
        network.RadioType.Length > 0 ? network.RadioType : "—",
        network.IsConnected ? "Connected" : "Visible",
        network.IsConnected ? WifiRow.ConnectedBrush : WifiRow.VisibleBrush,
        $"{network.Ssid}\nBSSID {network.Bssid}\nSignal {network.SignalPercent}% · channel {network.Channel} ({network.Band})\n{network.SecurityText} · {network.RadioType}\n{(network.IsConnected ? "Connected to this network" : "Visible access point")}");

    private void CancelBluetoothScan()
    {
        if (!IsBluetoothScanning)
            return;

        _bluetoothCts?.Cancel();
        BluetoothStatusText = "Stopping the Bluetooth listener…";
    }

    private async Task ScanBluetoothAsync()
    {
        if (IsBluetoothScanning)
            return;

        BluetoothDevices.Clear();
        OnPropertyChanged(nameof(HasBluetoothResults));
        OnPropertyChanged(nameof(ShowBluetoothEmpty));
        BluetoothSummaryText = string.Empty;
        BluetoothStatusText = "Listening for Bluetooth LE advertisements…";
        BluetoothEmptyTitle = "Listening…";
        BluetoothEmptyText = "Keep the target device awake and advertising. Classic-only devices will not appear.";
        IsBluetoothScanning = true;
        _bluetoothCts = new CancellationTokenSource();

        try
        {
            var progress = new Progress<BluetoothScanProgress>(report =>
                BluetoothStatusText =
                    $"Listening · {report.Elapsed.TotalSeconds:0}s / {report.Duration.TotalSeconds:0}s · {report.Devices} devices");

            var result = await Task.Run(
                    () => _bluetoothScanner.ScanAsync(
                        BluetoothScanner.DefaultDuration,
                        progress,
                        _bluetoothCts.Token))
                .ConfigureAwait(true);

            foreach (var device in result.Devices)
                BluetoothDevices.Add(ToBluetoothRow(device));

            BluetoothSummaryText = result.Devices.Count == 0
                ? string.Empty
                : $"{result.Devices.Count} devices · {result.Devices.Count(device => device.Connectable)} connectable";

            BluetoothStatusText = result.Note
                ?? $"Last scan {DateTime.Now:HH:mm:ss} · {result.Duration.TotalSeconds:0.0} s";
            BluetoothEmptyTitle = "No Bluetooth devices";
            BluetoothEmptyText = result.Note
                ?? "No Bluetooth LE advertisements were seen. Classic-only devices do not appear here.";
            _ = EnrichBluetoothVendorsAsync();
        }
        catch (OperationCanceledException)
        {
            BluetoothStatusText = "Bluetooth scan cancelled.";
            BluetoothEmptyTitle = "Scan cancelled";
            BluetoothEmptyText = "The listener stopped before any results were kept.";
        }
        catch (Exception ex)
        {
            BluetoothStatusText = $"Bluetooth scan failed: {ex.Message}";
            BluetoothEmptyTitle = "Bluetooth scan failed";
            BluetoothEmptyText = ex.Message;
        }
        finally
        {
            _bluetoothCts?.Dispose();
            _bluetoothCts = null;
            IsBluetoothScanning = false;
            OnPropertyChanged(nameof(HasBluetoothResults));
            OnPropertyChanged(nameof(ShowBluetoothEmpty));
        }
    }

    private static BluetoothRow ToBluetoothRow(BleDevice device) => new(
        device.Name,
        device.Vendor,
        device.DeviceType,
        device.Address,
        $"{device.Rssi} dBm",
        BluetoothRow.SignalBrushFor(device.Rssi),
        device.Connectable ? "Yes" : "No",
        device.Services.Count == 0
            ? "—"
            : device.Services.Count <= 2
                ? string.Join(", ", device.Services)
                : $"{string.Join(", ", device.Services.Take(2))} +{device.Services.Count - 2}",
        $"{device.Name}\nVendor {device.Vendor}\nType {device.DeviceType}\nAddress {device.Address} ({device.AddressType})\nSignal {device.Rssi} dBm\nAdvertisement {device.AdvertisementType}\n{(device.Connectable ? "Connectable" : "Not connectable")}\nServices: {(device.Services.Count == 0 ? "none advertised" : string.Join(", ", device.Services))}\nLast seen {device.LastSeen:HH:mm:ss}");

    private async Task FindLocationAsync()
    {
        if (IsLocating)
            return;

        IsLocating = true;
        _locationInsightsCts?.Cancel();
        _locationInsightsCts?.Dispose();
        _locationInsightsCts = null;
        NearbyPlaces.Clear();
        NearbyMapPlaces = [];
        LocationNearbySummaryText = "Waiting for a location fix…";
        LocationInsightsStatusText = string.Empty;
        LocationStatusText = "Asking Windows for a location fix…";
        LocationNoteText = "Windows location is tried first. IP location is city-level and needs internet access.";

        try
        {
            var result = await _locationScanner.TryGetAsync(TimeSpan.FromSeconds(6)).ConfigureAwait(true);

            if (result.Fix is { } fix)
            {
                ApplyLocation(fix, _selfGeo);
                LocationStatusText = "Windows location fix acquired.";
                LocationNoteText = result.Detail ?? $"Source: {fix.Source}.";
                StartLocationInsights(fix.Latitude, fix.Longitude, approximate: false);
                return;
            }

            var point = _selfGeo ?? await _geo.LocateSelfAsync().ConfigureAwait(true);
            if (point is { } geo)
            {
                if (_selfGeo is null)
                {
                    _selfGeo = geo;
                    OnPropertyChanged(nameof(LocalPublicIpText));
                    OnPropertyChanged(nameof(LocalIspText));
                    RebuildMarkers();
                }

                ApplyIpLocation(geo);
                LocationStatusText = "Windows location unavailable — showing approximate IP location.";
                LocationNoteText = result.Detail is { Length: > 0 }
                    ? $"{result.Status} {result.Detail}"
                    : result.Status;
                StartLocationInsights(geo.Latitude, geo.Longitude, approximate: true);
                return;
            }

            ClearLocation();
            LocationStatusText = "No location fix was available.";
            LocationNoteText = result.Detail is { Length: > 0 } ? $"{result.Status} {result.Detail}" : result.Status;
        }
        catch (Exception ex)
        {
            ClearLocation();
            LocationStatusText = $"Location lookup failed: {ex.Message}";
            LocationNoteText = "Check Windows location permissions and internet access, then try again.";
        }
        finally
        {
            IsLocating = false;
        }
    }

    private void ApplyLocation(LocationFix fix, GeoPoint? point)
    {
        LocationCoordinatesText = string.Create(
            CultureInfo.InvariantCulture,
            $"{fix.Latitude:0.00000}, {fix.Longitude:0.00000}");
        LocationLatitude = fix.Latitude;
        LocationLongitude = fix.Longitude;
        LocationAccuracyText = fix.AccuracyMeters is { } accuracy ? $"±{accuracy:0} m" : "—";
        LocationAltitudeText = fix.AltitudeMeters is { } altitude
            ? fix.AltitudeAccuracyMeters is { } altitudeAccuracy
                ? $"{altitude:0} m ±{altitudeAccuracy:0} m"
                : $"{altitude:0} m"
            : "—";
        LocationSpeedText = fix.SpeedMetersPerSecond is { } speed
            ? $"{speed:0.0} m/s · {speed * 3.6:0.0} km/h"
            : "—";
        LocationHeadingText = fix.HeadingDegrees is { } heading
            ? $"{heading:0}° {Compass(heading)}"
            : "—";
        LocationSourceText = fix.Source;
        LocationCityText = point is { } place && place.LocationText.Length > 0
            ? place.LocationText
            : "—";
        LocationNetworkText = point is { } network && network.NetworkText.Length > 0
            ? network.NetworkText
            : "—";
        LocationUpdatedText = fix.Timestamp.ToLocalTime().ToString("HH:mm:ss");
        IsApproximateLocation = false;
        HasLocationFix = true;
        HeadingDegrees = fix.HeadingDegrees ?? double.NaN;
        SpeedMetersPerSecond = fix.SpeedMetersPerSecond ?? double.NaN;

        LocationMapMarkers =
        [
            new GeoMarker(
                fix.Latitude,
                fix.Longitude,
                IsLocal: true,
                fix.Source,
                point?.City,
                point?.Country)
        ];
    }

    private void ApplyIpLocation(GeoPoint point)
    {
        LocationCoordinatesText = string.Create(
            CultureInfo.InvariantCulture,
            $"{point.Latitude:0.00000}, {point.Longitude:0.00000}");
        LocationLatitude = point.Latitude;
        LocationLongitude = point.Longitude;
        LocationAccuracyText = "City-level";
        LocationAltitudeText = "—";
        LocationSpeedText = "—";
        LocationHeadingText = "—";
        LocationSourceText = "IP address (approximate)";
        LocationCityText = point.LocationText.Length > 0 ? point.LocationText : "—";
        LocationNetworkText = point.NetworkText.Length > 0 ? point.NetworkText : "—";
        LocationUpdatedText = DateTimeOffset.Now.ToLocalTime().ToString("HH:mm:ss");
        IsApproximateLocation = true;
        HasLocationFix = true;
        HeadingDegrees = double.NaN;
        SpeedMetersPerSecond = double.NaN;

        LocationMapMarkers =
        [
            new GeoMarker(
                point.Latitude,
                point.Longitude,
                IsLocal: true,
                "Approximate IP location",
                point.City,
                point.Country)
        ];
    }

    private void ClearLocation()
    {
        HasLocationFix = false;
        IsApproximateLocation = false;
        LocationMapMarkers = [];
        LocationLatitude = double.NaN;
        LocationLongitude = double.NaN;
        LocationCoordinatesText = "—";
        LocationAccuracyText = "—";
        LocationAltitudeText = "—";
        LocationSpeedText = "—";
        LocationHeadingText = "—";
        LocationAddressText = "—";
        LocationUpdatedText = "—";
        NearbyPlaces.Clear();
        NearbyMapPlaces = [];
        LocationNearbySummaryText = "No nearby places loaded yet.";
        LocationInsightsStatusText = string.Empty;
    }

    private void StartLocationInsights(double latitude, double longitude, bool approximate)
    {
        _locationInsightsCts?.Cancel();
        _locationInsightsCts?.Dispose();
        _locationInsightsCts = new CancellationTokenSource();
        _ = LoadLocationInsightsAsync(latitude, longitude, approximate, _locationInsightsCts.Token);
        _ = LoadLocationContextAsync(latitude, longitude, approximate, _locationInsightsCts.Token);
    }

    private async Task LoadLocationInsightsAsync(
        double latitude,
        double longitude,
        bool approximate,
        CancellationToken cancellationToken)
    {
        LocationAddressText = "Looking up…";
        LocationNearbySummaryText = approximate
            ? "Looking for places around the IP city centre…"
            : "Looking for places within 2 km…";
        LocationInsightsStatusText = string.Empty;

        try
        {
            var result = await _locationInsights.LookupAsync(latitude, longitude, cancellationToken)
                .ConfigureAwait(true);

            if (cancellationToken.IsCancellationRequested)
                return;

            LocationAddressText = result.Address ?? "—";
            LocationNearbySummaryText = result.Places.Count == 0
                ? "No named places within 2 km."
                : $"{result.Places.Count} places within 2 km";
            LocationInsightsStatusText = approximate
                ? "IP location is city-level, so these places are around the city centre, not your exact position."
                : result.Note ?? string.Empty;

            NearbyPlaces.Clear();
            foreach (var place in result.Places)
                NearbyPlaces.Add(ToNearbyPlaceRow(place));

            NearbyMapPlaces = result.Places;
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            LocationAddressText = "—";
            LocationNearbySummaryText = "Nearby places unavailable.";
            LocationInsightsStatusText = ex.Message;
            NearbyPlaces.Clear();
            NearbyMapPlaces = [];
        }
    }

    private static NearbyPlaceRow ToNearbyPlaceRow(NearbyPlace place) => new(
        place.Name,
        place.Category,
        DistanceText(place.DistanceMeters),
        $"{Compass(place.BearingDegrees)} · {place.BearingDegrees:0}°",
        NearbyPlaceRow.BrushFor(place.Group),
        place.Latitude,
        place.Longitude,
        $"{place.Name}\n{place.Category}\n{place.DistanceMeters:0} m away, {Compass(place.BearingDegrees)} ({place.BearingDegrees:0}°)\n{place.Latitude:0.00000}, {place.Longitude:0.00000}");

    private static string DistanceText(double meters) =>
        meters < 1000 ? $"{meters:0} m" : $"{meters / 1000:0.0} km";

    private static string Compass(double degrees)
    {
        var directions = new[] { "N", "NE", "E", "SE", "S", "SW", "W", "NW" };
        var index = (int)Math.Round((((degrees % 360) + 360) % 360) / 45) % directions.Length;
        return directions[index];
    }

    private async Task ScanUpnpAsync()
    {
        if (IsUpnpScanning)
            return;

        UpnpDevices.Clear();
        OnPropertyChanged(nameof(HasUpnpResults));
        OnPropertyChanged(nameof(ShowUpnpEmpty));
        UpnpSummaryText = string.Empty;
        UpnpStatusText = "Searching for UPnP devices…";
        UpnpEmptyTitle = "Scanning…";
        UpnpEmptyText = "Sending an SSDP discovery request and reading device descriptions.";
        IsUpnpScanning = true;

        try
        {
            var progress = new Progress<UpnpScanProgress>(report =>
                UpnpStatusText = $"Discovering · {report.Elapsed.TotalSeconds:0.0}s · {report.Found} replied");

            var result = await Task.Run(
                    () => _upnpScanner.ScanAsync(
                        UpnpScanner.DefaultDuration,
                        progress,
                        CancellationToken.None))
                .ConfigureAwait(true);

            foreach (var device in result.Devices)
                UpnpDevices.Add(ToUpnpRow(device));

            UpnpSummaryText = result.Devices.Count == 0
                ? string.Empty
                : $"{result.Devices.Count} devices · {result.Devices.Select(device => device.DeviceType).Distinct(StringComparer.OrdinalIgnoreCase).Count()} types";

            UpnpStatusText = result.Note
                ?? $"Last scan {DateTime.Now:HH:mm:ss} · {result.Duration.TotalSeconds:0.0} s";
            UpnpEmptyTitle = "No UPnP devices";
            UpnpEmptyText = result.Note
                ?? "No UPnP devices answered. Multicast may be blocked on this network.";
        }
        catch (Exception ex)
        {
            UpnpStatusText = $"UPnP scan failed: {ex.Message}";
            UpnpEmptyTitle = "UPnP scan failed";
            UpnpEmptyText = ex.Message;
        }
        finally
        {
            IsUpnpScanning = false;
            OnPropertyChanged(nameof(HasUpnpResults));
            OnPropertyChanged(nameof(ShowUpnpEmpty));
        }
    }

    private static UpnpRow ToUpnpRow(UpnpDevice device) => new(
        device.Name,
        device.DeviceType,
        device.Manufacturer.Length > 0 ? device.Manufacturer : "—",
        device.Model.Length > 0 ? device.Model : "—",
        device.Address,
        $"{device.Name}\nType {device.DeviceType}\nManufacturer {(device.Manufacturer.Length > 0 ? device.Manufacturer : "unknown")}\nModel {(device.Model.Length > 0 ? device.Model : "unknown")}\nAddress {device.Address}\n{device.Server}\n{device.Location}");

    /// <summary>Scores the address of every browser's active tab and refreshes the threat lists.</summary>
    private void AnalyzeBrowserUrls(IReadOnlyDictionary<string, BrowserTabInfo> tabs)
    {
        var now = DateTimeOffset.Now;

        foreach (var (process, info) in tabs)
        {
            if (string.IsNullOrWhiteSpace(info.Address))
                continue;

            var assessment = UrlAnalyzer.Assess(info.Address);
            if (string.IsNullOrEmpty(assessment.Host))
                continue;

            TrackBlockedAttempt(process, assessment.Url, assessment.Host, now);

            if (!assessment.IsExempt && assessment.Score >= 50)
                _monitors?.ReportSuspiciousHost(assessment.Host, process, assessment.Score, assessment.Reasons);

            var key = process + "|" + assessment.Url;
            if (!_urlTracks.TryGetValue(key, out var track))
            {
                track = new UrlTrack
                {
                    Url = assessment.Url,
                    Host = assessment.Host,
                    Process = process,
                    FirstSeen = now
                };
                _urlTracks[key] = track;
            }

            // Keep the worst verdict for as long as the address stays open.
            if (assessment.Score >= (track.Assessment?.Score ?? -1))
                track.Assessment = assessment;

            track.LastSeen = now;
            track.Hits++;
        }

        PruneUrlTracks(now);
        RebuildThreatRows();
    }

    /// <summary>
    /// Browser URLs are unique per tab; over a long session the track table would otherwise
    /// grow without bound. Drop entries idle for 30 minutes, then keep the newest 300.
    /// </summary>
    private void PruneUrlTracks(DateTimeOffset now)
    {
        if (_urlTracks.Count == 0)
            return;

        var cutoff = now - UrlTrackRetention;
        foreach (var key in _urlTracks
                     .Where(pair => pair.Value.LastSeen < cutoff)
                     .Select(pair => pair.Key)
                     .ToList())
        {
            _urlTracks.Remove(key);
        }

        if (_urlTracks.Count <= MaxUrlTracks)
            return;

        foreach (var key in _urlTracks
                     .OrderBy(pair => pair.Value.LastSeen)
                     .Take(_urlTracks.Count - MaxUrlTracks)
                     .Select(pair => pair.Key)
                     .ToList())
        {
            _urlTracks.Remove(key);
        }
    }

    private void RebuildThreatRows()
    {
        // A cached reputation completes synchronously, so enrichment can call back into this
        // method while the outer pass is still building rows. Queue instead of nesting.
        if (_rebuilding)
        {
            _rebuildQueued = true;
            return;
        }

        _rebuilding = true;
        try
        {
            BuildThreatRows();
        }
        finally
        {
            _rebuilding = false;
        }

        RebuildTraffic();

        if (_rebuildQueued)
        {
            _rebuildQueued = false;
            RebuildThreatRows();
        }
    }

    private void BuildThreatRows()
    {
        var findings = new List<UrlFindingRow>(_urlTracks.Count);
        var danger = 0;
        var suspicious = 0;
        var watch = 0;

        foreach (var track in _urlTracks.Values
                     .OrderBy(track => track.Assessment is null
                         ? UrlCategories.Rank(UrlCategory.Safe)
                         : UrlCategories.Rank(UrlCategories.For(track.Assessment)))
                     .ThenByDescending(track => track.Assessment?.Score ?? 0)
                     .ThenByDescending(track => track.LastSeen))
        {
            if (track.Assessment is not { } assessment)
                continue;

            var score = assessment.Score;
            var category = assessment.IsExempt ? UrlCategory.Safe : UrlCategories.For(score);
            var isSuspicious = category is UrlCategory.Danger or UrlCategory.Suspicious;
            var reasons = assessment.Reasons;

            switch (category)
            {
                case UrlCategory.Danger:
                    danger++;
                    break;
                case UrlCategory.Suspicious:
                    suspicious++;
                    break;
                case UrlCategory.Watch:
                    watch++;
                    break;
            }

            findings.Add(new UrlFindingRow(
                track.Process + "|" + track.Url,
                track.Url,
                track.Host,
                track.Process,
                score.ToString(CultureInfo.InvariantCulture),
                UrlCategories.Label(category),
                UrlCategories.Label(category),
                SeverityBrushes.For(category),
                reasons,
                track.LastSeen.ToString("HH:mm:ss", CultureInfo.CurrentCulture),
                isSuspicious));
        }

        RowSync.Apply(UrlFindings, findings, row => row.Key);

        AnalyzedUrlCount = findings.Count;
        SuspiciousUrlCount = findings.Count(row => row.IsSuspicious);

        UrlScanSummary = findings.Count == 0
            ? "No browser page seen yet — open one and DoorNet scores it within a few seconds."
            : $"{findings.Count} addresses · {danger} danger · {suspicious} suspicious · {watch} watch · {findings.Count - danger - suspicious - watch} safe";

        OnPropertyChanged(nameof(AlertsTabLabel));
        OnPropertyChanged(nameof(AlertsSummary));
        OnPropertyChanged(nameof(UrlScanSummary));

        RebuildAppAccessAlerts();
    }

    /// <summary>Samples the socket tables on a short cadence so brief transfers still appear.</summary>
    private async Task SampleTrafficAsync()
    {
        if (_trafficSampling || _disposed || !_isCapturing)
            return;

        _trafficSampling = true;
        try
        {
            var snapshot = await Task.Run(_connectionSource.Snapshot).ConfigureAwait(true);
            MergeTraffic(snapshot, rebuild: false);
        }
        catch (Exception)
        {
            // Adapters come and go; the next sample retries.
        }
        finally
        {
            _trafficSampling = false;
        }
    }

    private void MergeTraffic(IReadOnlyList<ConnectionInfo> connections, bool rebuild)
    {
        var now = DateTimeOffset.Now;

        TrackAppAccess(connections);

        foreach (var connection in connections)
        {
            var key = connection.Key;
            _recentTraffic[key] = _recentTraffic.TryGetValue(key, out var previous)
                ? previous with { LastSeen = now }
                : new RecentTraffic(connection, now);
        }

        var cutoff = now - TrafficRetention;
        foreach (var key in _recentTraffic.Where(pair => pair.Value.LastSeen < cutoff).Select(pair => pair.Key).ToList())
            _recentTraffic.Remove(key);

        if (rebuild)
            RebuildTraffic();
    }

    /// <summary>One list for everything: scored pages, every live socket, and the ICMP counters.</summary>
    private void RebuildTraffic()
    {
        var rows = new List<TrafficRow>(_recentTraffic.Count + _urlTracks.Count + 1);
        var danger = 0;
        var suspicious = 0;
        var watch = 0;

        foreach (var track in _urlTracks.Values)
        {
            if (track.Assessment is not { } assessment)
                continue;

            var score = assessment.Score;
            var category = assessment.IsExempt ? UrlCategory.Safe : UrlCategories.For(score);

            switch (category)
            {
                case UrlCategory.Danger:
                    danger++;
                    break;
                case UrlCategory.Suspicious:
                    suspicious++;
                    break;
                case UrlCategory.Watch:
                    watch++;
                    break;
            }

            rows.Add(new TrafficRow(
                "page|" + track.Process + "|" + track.Url,
                UrlCategories.Label(category),
                SeverityBrushes.For(category),
                track.Process,
                "Out",
                track.Url.StartsWith("https", StringComparison.OrdinalIgnoreCase) ? "HTTPS" : "HTTP",
                track.Host,
                "page",
                track.Url,
                score.ToString(CultureInfo.InvariantCulture),
                track.LastSeen.ToString("HH:mm:ss", CultureInfo.CurrentCulture),
                category is UrlCategory.Danger or UrlCategory.Suspicious));
        }

        foreach (var entry in _recentTraffic.Values.OrderByDescending(item => item.LastSeen).Take(400))
        {
            var connection = entry.Connection;

            // The process cache prefers the friendly description ("The curl executable");
            // the traffic list wants the file name people actually type.
            var agent = Path.GetFileName(connection.ExecutablePath);
            if (string.IsNullOrWhiteSpace(agent))
                agent = connection.ProcessName;

            rows.Add(new TrafficRow(
                "sock|" + connection.Key,
                "Live",
                SeverityBrushes.Low,
                agent,
                DirectionOf(connection),
                connection.ProtocolLabel,
                connection.IsListening
                    ? (connection.LocalAddress is "0.0.0.0" or "::" or "[::]"
                        ? $"*:{connection.LocalPort}"
                        : $"{connection.LocalAddress}:{connection.LocalPort}")
                    : connection.RemoteEndpoint,
                connection.State,
                $"pid {connection.ProcessId}",
                string.Empty,
                string.Empty,
                false));
        }

        var icmp = LocalTrafficStats.ReadIcmp();
        rows.Add(new TrafficRow(
            "icmp",
            "Info",
            SeverityBrushes.Low,
            "icmp",
            "In/Out",
            "ICMP",
            "echo",
            "—",
            icmp.HasActivity ? icmp.Summary : "no echo traffic yet",
            string.Empty,
            string.Empty,
            false));

        // DoorNet itself, so the app is visible here like any other agent.
        var selfPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(selfPath))
        {
            rows.Add(new TrafficRow(
                "self",
                "App",
                SeverityBrushes.Medium,
                Path.GetFileName(selfPath),
                "—",
                "—",
                "this app",
                "running",
                selfPath,
                string.Empty,
                string.Empty,
                false));
        }

        var ordered = rows
            .OrderBy(row => RankOf(row.Tag))
            .ThenByDescending(row => ParseScore(row.ScoreText))
            .ToList();

        _allTraffic = ordered;
        RebuildProtocolFilters();
        ApplyTrafficFilter();

        OnPropertyChanged(nameof(HasTraffic));

        TrafficSummary = $"{_recentTraffic.Count} {(_recentTraffic.Count == 1 ? "socket" : "sockets")} · " +
                         $"{_urlTracks.Count} {(_urlTracks.Count == 1 ? "page" : "pages")} · " +
                         $"{danger} danger · {suspicious} suspicious · {watch} watch";
        IcmpSummary = icmp.HasActivity ? icmp.Summary : "no ICMP echo traffic seen yet";
    }

    /// <summary>Offers All plus whichever protocols are actually present right now.</summary>
    private void RebuildProtocolFilters()
    {
        var options = new List<ProtocolFilterOption>
        {
            new("all", "All", _allTraffic.Count)
        };

        Add("TCP", "TCP");
        Add("UDP", "UDP");
        Add("ICMP", "ICMP");
        Add("web", "Web");

        if (options.All(option => option.Key != _selectedFilterKey))
            _selectedFilterKey = "all";

        ProtocolFilters.Clear();
        foreach (var option in options)
            ProtocolFilters.Add(option);

        OnPropertyChanged(nameof(ProtocolFilterLabel));
        return;

        void Add(string key, string label)
        {
            var count = _allTraffic.Count(row => key == "web"
                ? row.Protocol is "HTTP" or "HTTPS"
                : row.Protocol == key);

            if (count > 0)
                options.Add(new ProtocolFilterOption(key, label, count));
        }
    }

    private void SelectProtocolFilter(object? parameter)
    {
        if (parameter is not ProtocolFilterOption option)
            return;

        _selectedFilterKey = option.Key;
        OnPropertyChanged(nameof(ProtocolFilterLabel));
        ApplyTrafficFilter();
    }

    private void ApplyTrafficFilter()
    {
        var visible = _selectedFilterKey == "all"
            ? _allTraffic
            : _allTraffic.Where(row => _selectedFilterKey == "web"
                ? row.Protocol is "HTTP" or "HTTPS"
                : row.Protocol == _selectedFilterKey).ToList();

        RowSync.Apply(Traffic, visible, row => row.Key);
    }


    private static int RankOf(string tag) => tag switch
    {
        "Danger" => 0,
        "Suspicious" => 1,
        "Watch" => 2,
        "Safe" => 3,
        "Live" => 4,
        "App" => 5,
        _ => 6
    };

    private static int ParseScore(string text) => int.TryParse(text, out var score) ? score : -1;

    private static string DirectionOf(ConnectionInfo connection)
    {
        if (connection.IsListening)
            return "Listen";

        if (connection.Protocol == TransportProtocol.Udp)
            return connection.RemotePort == 0 ? "Listen" : "Out";

        return connection.LocalPort >= 32768 ? "Out" : "In";
    }

    private sealed record RecentTraffic(ConnectionInfo Connection, DateTimeOffset LastSeen);

    /// <summary>Only real, public targets are sent to a third party.</summary>
    private static bool IsPublicHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return false;

        if (!System.Net.IPAddress.TryParse(host.Trim('[', ']'), out var address))
            return !host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                   && !host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)
                   && !host.EndsWith(".lan", StringComparison.OrdinalIgnoreCase)
                   && !host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase);

        if (address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || System.Net.IPAddress.IsLoopback(address))
            return false;

        var bytes = address.GetAddressBytes();
        return bytes.Length != 4
               || (bytes[0] != 10
                   && !(bytes[0] == 192 && bytes[1] == 168)
                   && !(bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
                   && !(bytes[0] == 169 && bytes[1] == 254));
    }

    private void SaveApiKey()
    {
        var key = (ApiKeyInput ?? string.Empty).Trim();
        if (key.Length < 16)
        {
            ApiKeyInput = string.Empty;
            OnPropertyChanged(nameof(ReputationStatusText));
            return;
        }

        SettingsStore.SaveApiKey(key);
        _reputation.Configure(key);
        ApiKeyInput = string.Empty;

        OnPropertyChanged(nameof(ReputationStatusText));
        NotifyApiKeyChanged();
        RebuildThreatRows();
    }

    private void ClearApiKey()
    {
        SettingsStore.SaveApiKey(null);
        _reputation.Configure(null);
        ApiKeyInput = string.Empty;

        OnPropertyChanged(nameof(ReputationStatusText));
        NotifyApiKeyChanged();
    }

    /// <summary>One address as it was seen, keeping the worst verdict for the session.</summary>
    private sealed class UrlTrack
    {
        public required string Url { get; init; }
        public required string Host { get; init; }
        public required string Process { get; init; }
        public DateTimeOffset FirstSeen { get; init; }
        public DateTimeOffset LastSeen { get; set; }
        public int Hits { get; set; }
        public UrlAssessment? Assessment { get; set; }
    }

    /// <summary>
    /// Starts the chart with a full-width zero baseline instead of an empty plot that only
    /// fills after several one-second samples.
    /// </summary>
    private void SeedHistory()
    {
        _history.Clear();
        var now = DateTimeOffset.Now;
        for (var i = HistoryCapacity - 1; i >= 0; i--)
            _history.Add(new ThroughputPoint(now.AddSeconds(-i), 0, 0));

        ChartPoints = _history.ToArray();
    }

    private void ResetSession()    {
        _sampler.Reset();
        _usageTotals.Clear();
        _peakDown = 0;
        _peakUp = 0;

        SeedHistory();
        DownValue = "0";
        DownUnit = "B/s";
        UpValue = "0";
        UpUnit = "B/s";
        TotalValue = "0";
        TotalUnit = "B";
        DownPeakText = "peak 0 B/s";
        UpPeakText = "peak 0 B/s";
        SessionSplitText = "↓ 0 B   ↑ 0 B";
        IsNetworkIdle = true;
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _timer.Stop();
        _trafficTimer.Stop();
        (_perAppSource as IDisposable)?.Dispose();
        _tabProbeCts.Cancel();
        _tabProbeCts.Dispose();
        _portScanCts?.Cancel();
        _portScanCts?.Dispose();
        _bluetoothCts?.Cancel();
        _bluetoothCts?.Dispose();
        _locationInsightsCts?.Cancel();
        _locationInsightsCts?.Dispose();
        _aircraftCts?.Cancel();
        _aircraftCts?.Dispose();
        _inspectorTimer?.Stop();
        _monitors?.Dispose();
        _packetCapture.Stop();
        _httpsProxy.Stop(removeCertificate: !_keepCertificateInstalled);
        _geo.Dispose();
        _macVendors.Dispose();
        _reputation.Dispose();
    }
}