using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using DoorNet.Core.Scanning;
using Microsoft.Win32;

namespace DoorNet.Capture;

[Flags]
public enum MonitorFeature
{
    None = 0,
    SystemFiles = 1,
    Devices = 2,
    Proxy = 4,
    Dns = 8,
    Arp = 16,
    Rdp = 32,
    Firewall = 64,
    Wifi = 128,
    SuspiciousHosts = 256,
    InternetAccess = 512,
    WhileAway = 1024,
    All = SystemFiles | Devices | Proxy | Dns | Arp | Rdp | Firewall | Wifi
          | SuspiciousHosts | InternetAccess | WhileAway
}

/// <summary>One security-monitor event. The UI merges these into the normal Alerts list.</summary>
public sealed record MonitorEvent(
    string Key,
    string Kind,
    string Title,
    string Detail,
    DateTimeOffset SeenAt);

/// <summary>
/// Lightweight periodic checks for the common "something changed" security events:
/// proxy/DNS settings, RDP, ARP gateway changes, new LAN devices, firewall rules, system
/// driver files and Wi-Fi duplicate-SSID/security mismatches. It never blocks the UI.
/// </summary>
public sealed class SecurityMonitors : IDisposable
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan AwayThreshold = TimeSpan.FromMinutes(5);

    private readonly Action<MonitorEvent, bool> _raise;
    private readonly Action<string>? _status;
    private readonly object _gate = new();
    private readonly HashSet<string> _reported = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<string> _fileEvents = new();
    private readonly Dictionary<string, DateTimeOffset> _fileDebounce = new(StringComparer.OrdinalIgnoreCase);
    private readonly WifiScanner _wifi = new();
    private readonly WindowsFirewallController _firewall = new();

    private System.Threading.Timer? _timer;
    private FileSystemWatcher? _driverWatcher;
    private FileSystemWatcher? _hostsWatcher;
    private string _proxy = string.Empty;
    private string _dns = string.Empty;
    private string _firewallRules = string.Empty;
    private Dictionary<string, string> _arp = new(StringComparer.OrdinalIgnoreCase);
    private string _gatewayMac = string.Empty;
    private bool _rdpListening;
    private int _pollCount;
    private bool _wifiScanning;
    private bool _away;
    private int _awayEvents;
    private DateTimeOffset _awayStarted;
    private string _statusText = "Starting…";
    private int _enabledFeatures = (int)MonitorFeature.All;

    public SecurityMonitors(Action<MonitorEvent, bool> raise, Action<string>? status = null)
    {
        _raise = raise;
        _status = status;
    }

    public MonitorFeature EnabledFeatures
    {
        get => (MonitorFeature)Volatile.Read(ref _enabledFeatures);
        set => Volatile.Write(ref _enabledFeatures, (int)value);
    }

    private bool IsOn(MonitorFeature feature) => (EnabledFeatures & feature) != 0;

    public string StatusText
    {
        get
        {
            lock (_gate)
                return _statusText;
        }
    }

    public void Start()
    {
        if (_timer is not null)
            return;

        lock (_gate)
        {
            _proxy = ReadProxy();
            _dns = ReadDns();
            _firewallRules = ReadFirewallRules();
            _arp = ReadArp();
            _gatewayMac = GatewayMac(_arp);
            StatusTextLocked("Watching proxy, DNS, firewall, ARP, RDP, devices, drivers and Wi-Fi.");
        }

        _timer = new System.Threading.Timer(_ => Poll(), null, PollInterval, PollInterval);
        StartDriverWatcher();
    }

    public void Stop()
    {
        _timer?.Dispose();
        _timer = null;
        _driverWatcher?.Dispose();
        _driverWatcher = null;
        _hostsWatcher?.Dispose();
        _hostsWatcher = null;
    }

    /// <summary>Called by the browser URL tracker for a local heuristic hit.</summary>
    public void ReportSuspiciousHost(string host, string process, int score, string reasons)
    {
        if (!IsOn(MonitorFeature.SuspiciousHosts) || string.IsNullOrWhiteSpace(host))
            return;

        var key = "host:" + host.ToLowerInvariant();
        lock (_gate)
        {
            if (!_reported.Add(key))
                return;
        }

        Raise(new MonitorEvent(
            key,
            "SUSPICIOUS HOST",
            host,
            $"{process} · score {score} · {reasons}",
            DateTimeOffset.Now));
    }

    /// <summary>Called when an app that had been quiet starts reaching the internet again.</summary>
    public void ReportAppOnline(string path, string name)
    {
        if (!IsOn(MonitorFeature.InternetAccess) || string.IsNullOrWhiteSpace(path))
            return;

        var key = "online:" + path.ToLowerInvariant();
        lock (_gate)
        {
            if (!_reported.Add(key))
                return;
        }

        Raise(new MonitorEvent(
            key,
            "APP ONLINE",
            name,
            $"{path} resumed internet access.",
            DateTimeOffset.Now));
    }

    private void Poll()
    {
        if (EnabledFeatures == MonitorFeature.None)
            return;

        try
        {
            _pollCount++;
            var proxy = ReadProxy();
            if (proxy != _proxy)
            {
                _proxy = proxy;
                if (IsOn(MonitorFeature.Proxy))
                {
                    EmitOnce(
                        "proxy:" + proxy,
                        "PROXY",
                        "Proxy settings changed",
                        proxy.Length == 0 ? "System proxy is now off." : proxy);
                }
            }

            var dns = ReadDns();
            if (dns != _dns)
            {
                _dns = dns;
                if (IsOn(MonitorFeature.Dns))
                    EmitOnce("dns:" + dns, "DNS", "DNS servers changed", dns);
            }

            if (_pollCount % 12 == 0)
            {
                var rules = ReadFirewallRules();
                if (rules != _firewallRules)
                {
                    _firewallRules = rules;
                    if (IsOn(MonitorFeature.Firewall))
                        EmitOnce("firewall:" + rules.GetHashCode(), "FIREWALL", "Firewall rules changed", rules);
                }
            }

            if (IsOn(MonitorFeature.Rdp))
                CheckRdp();

            if (IsOn(MonitorFeature.Arp) || IsOn(MonitorFeature.Devices))
                CheckArp();

            if (IsOn(MonitorFeature.SystemFiles))
                DrainFileEvents();

            if (IsOn(MonitorFeature.WhileAway))
                CheckAway();
            else
                _away = false;

            if (IsOn(MonitorFeature.Wifi) && _pollCount % 12 == 0)
                _ = ScanWifiAsync();

            var proxyState = proxy is "Off" or "Unavailable" ? proxy.ToLowerInvariant() : "set";
            SetStatus(
                $"Proxy {proxyState} · DNS {(dns.Length == 0 ? "none" : dns)} · " +
                $"ARP {(_gatewayMac.Length > 0 ? "gateway OK" : "no gateway")} · " +
                $"devices {_arp.Count} · RDP {(_rdpListening ? "listening" : "none")} · " +
                $"firewall {_firewallRules} · drivers {(_driverWatcher is null ? "unavailable" : "watched")}");
        }
        catch (Exception)
        {
            // A monitor must never take down the dashboard.
        }
    }

    private void CheckRdp()
    {
        var endpoints = new List<string>();
        var listening = false;

        try
        {
            foreach (var listener in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners())
            {
                if (listener.Port == 3389)
                    listening = true;
            }

            foreach (var connection in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections())
            {
                if (connection.LocalEndPoint.Port == 3389)
                {
                    if (connection.State == TcpState.Listen)
                        listening = true;
                    else
                        endpoints.Add($"{connection.RemoteEndPoint.Address}:{connection.RemoteEndPoint.Port}");
                }
                else if (connection.RemoteEndPoint.Port == 3389)
                {
                    endpoints.Add($"{connection.RemoteEndPoint.Address}:3389");
                }
            }
        }
        catch (NetworkInformationException)
        {
            return;
        }

        if (listening && !_rdpListening)
            EmitOnce("rdp:listen", "RDP", "RDP listener is enabled", "TCP 3389 is listening on this machine.");
        _rdpListening = listening;

        foreach (var endpoint in endpoints.Distinct(StringComparer.OrdinalIgnoreCase))
            EmitOnce("rdp:" + endpoint, "RDP", "RDP connection", endpoint);
    }

    private void CheckArp()
    {
        var current = ReadArp();
        if (current.Count == 0)
            return;

        var gateway = GatewayMac(current);
        if (IsOn(MonitorFeature.Arp))
        {
            if (_gatewayMac.Length > 0 && gateway.Length > 0
                && !string.Equals(_gatewayMac, gateway, StringComparison.OrdinalIgnoreCase))
            {
                EmitOnce(
                    "arp:gateway:" + gateway,
                    "ARP",
                    "Gateway MAC address changed",
                    $"{_gatewayMac} → {gateway}. Possible ARP spoofing.");
            }

            foreach (var group in current.GroupBy(pair => pair.Value, StringComparer.OrdinalIgnoreCase))
            {
                if (group.Count() > 1 && group.Select(pair => pair.Key).Distinct().Count() > 1)
                {
                    EmitOnce(
                        "arp:duplicate:" + group.Key,
                        "ARP",
                        "Duplicate MAC on the LAN",
                        $"{group.Key} claims {string.Join(", ", group.Select(pair => pair.Key))}.");
                }
            }
        }

        if (IsOn(MonitorFeature.Devices) && _arp.Count > 0)
        {
            foreach (var (address, mac) in current)
            {
                if (!_arp.ContainsKey(address))
                    EmitOnce("device:" + address + "|" + mac, "DEVICE", "New device on the LAN", $"{address} · {mac}");
            }
        }

        _arp = current;
        _gatewayMac = gateway;
    }

    private void DrainFileEvents()
    {
        var now = DateTimeOffset.Now;
        while (_fileEvents.TryDequeue(out var path))
        {
            if (_fileDebounce.TryGetValue(path, out var last) && now - last < TimeSpan.FromSeconds(3))
                continue;

            _fileDebounce[path] = now;
            EmitOnce(
                "file:" + path + ":" + now.Ticks / TimeSpan.TicksPerSecond,
                "SYSTEM FILE",
                "System driver file changed",
                path);
        }
    }

    private async Task ScanWifiAsync()
    {
        if (_wifiScanning)
            return;

        _wifiScanning = true;
        try
        {
            var result = await _wifi.ScanAsync().ConfigureAwait(false);
            foreach (var group in result.Networks
                         .Where(network => network.Ssid != "(hidden network)")
                         .GroupBy(network => network.Ssid, StringComparer.OrdinalIgnoreCase))
            {
                var accessPoints = group.ToList();
                var open = accessPoints.Any(network =>
                    network.Encryption.Length == 0
                    || network.Encryption.Equals("None", StringComparison.OrdinalIgnoreCase)
                    || network.Authentication.StartsWith("Open", StringComparison.OrdinalIgnoreCase));

                var secured = accessPoints.Any(network =>
                    network.Encryption.Length > 0
                    && !network.Encryption.Equals("None", StringComparison.OrdinalIgnoreCase)
                    && !network.Authentication.StartsWith("Open", StringComparison.OrdinalIgnoreCase));

                if (accessPoints.Count > 1 && open && secured)
                {
                    EmitOnce(
                        "wifi:" + group.Key,
                        "WI-FI",
                        "Possible evil twin",
                        $"{group.Key} has both open and secured BSSIDs: " +
                        string.Join(", ", accessPoints.Select(network => network.SecurityText).Distinct()));
                }
            }
        }
        catch (Exception)
        {
        }
        finally
        {
            _wifiScanning = false;
        }
    }

    private void CheckAway()
    {
        var idle = IdleSeconds();
        if (!_away && idle >= AwayThreshold.TotalSeconds)
        {
            _away = true;
            _awayEvents = 0;
            _awayStarted = DateTimeOffset.Now;
            return;
        }

        if (_away && idle < 30)
        {
            _away = false;
            var detail = _awayEvents == 0
                ? $"No new events while you were away since {_awayStarted:HH:mm}."
                : $"{_awayEvents} event(s) occurred since {_awayStarted:HH:mm}.";

            Raise(new MonitorEvent(
                "away:" + _awayStarted.Ticks,
                "WHILE AWAY",
                "While you were away",
                detail,
                DateTimeOffset.Now));
        }
    }

    private void StartDriverWatcher()
    {
        try
        {
            var drivers = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers");
            if (!Directory.Exists(drivers))
                return;

            _driverWatcher = new FileSystemWatcher(drivers, "*.sys")
            {
                IncludeSubdirectories = false,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                EnableRaisingEvents = true
            };
            _driverWatcher.Changed += (_, e) => _fileEvents.Enqueue(e.FullPath);
            _driverWatcher.Created += (_, e) => _fileEvents.Enqueue(e.FullPath);
            _driverWatcher.Deleted += (_, e) => _fileEvents.Enqueue(e.FullPath);
            _driverWatcher.Renamed += (_, e) => _fileEvents.Enqueue(e.FullPath);

            var hosts = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                "drivers", "etc", "hosts");
            if (File.Exists(hosts))
            {
                _hostsWatcher = new FileSystemWatcher(Path.GetDirectoryName(hosts)!, "hosts")
                {
                    IncludeSubdirectories = false,
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size
                };
                _hostsWatcher.Changed += (_, e) => _fileEvents.Enqueue(e.FullPath);
                _hostsWatcher.EnableRaisingEvents = true;
            }
        }
        catch (Exception)
        {
            _driverWatcher?.Dispose();
            _driverWatcher = null;
        }
    }

    private void EmitOnce(string key, string kind, string title, string detail)
    {
        lock (_gate)
        {
            if (!_reported.Add(key))
                return;
        }

        Raise(new MonitorEvent(key, kind, title, detail, DateTimeOffset.Now));
    }

    private void Raise(MonitorEvent monitorEvent)
    {
        lock (_gate)
        {
            if (_away)
                _awayEvents++;
        }

        _raise(monitorEvent, _away);
    }

    private void SetStatus(string text)
    {
        lock (_gate)
            StatusTextLocked(text);
    }

    private void StatusTextLocked(string text)
    {
        _statusText = text;
        _status?.Invoke(text);
    }

    private static string ReadProxy()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key is null)
                return string.Empty;

            var enabled = key.GetValue("ProxyEnable") is int value && value != 0;
            var server = key.GetValue("ProxyServer") as string ?? string.Empty;
            var auto = key.GetValue("AutoConfigURL") as string ?? string.Empty;
            return enabled
                ? $"On · {server}{(auto.Length > 0 ? " · PAC " + auto : string.Empty)}"
                : auto.Length > 0 ? $"PAC {auto}" : "Off";
        }
        catch (Exception)
        {
            return "Unavailable";
        }
    }

    private static string ReadDns()
    {
        try
        {
            var addresses = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up)
                .SelectMany(adapter => adapter.GetIPProperties().DnsAddresses)
                .Select(address => address.ToString())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(value => value, StringComparer.OrdinalIgnoreCase);

            return string.Join(", ", addresses);
        }
        catch (NetworkInformationException)
        {
            return string.Empty;
        }
    }

    private string ReadFirewallRules()
    {
        if (!Environment.IsPrivilegedProcess)
            return "unavailable";

        try
        {
            return _firewall.GetRuleSnapshot(allGroups: true);
        }
        catch (Exception)
        {
            return "unavailable";
        }
    }

    private static Dictionary<string, string> ReadArp()
    {
        const int ErrorInsufficientBuffer = 122;
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            var size = 0;
            var status = GetIpNetTable(IntPtr.Zero, ref size, false);

            // The sizing call normally returns ERROR_INSUFFICIENT_BUFFER (122). Only a
            // genuine failure or an empty table should stop us here.
            for (var attempt = 0;
                 attempt < 3 && size > 0 && (status == 0 || status == ErrorInsufficientBuffer);
                 attempt++)
            {
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    status = GetIpNetTable(buffer, ref size, false);
                    if (status != 0)
                        continue;

                    var rows = Marshal.ReadInt32(buffer);
                    for (var i = 0; i < rows; i++)
                    {
                        // MIB_IPNETROW is 24 bytes: index(4), addr length(4), MAC(8),
                        // IPv4 address(4), type(4).
                        var row = IntPtr.Add(buffer, 4 + (i * 24));
                        var length = Marshal.ReadInt32(row, 4);
                        if (length != 6)
                            continue;

                        var macBytes = new byte[6];
                        Marshal.Copy(IntPtr.Add(row, 8), macBytes, 0, 6);
                        if (!MacAddress.IsUnicast(macBytes))
                            continue;

                        var address = new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(row, 16)));
                        if (address.Equals(IPAddress.Broadcast)
                            || address.ToString().EndsWith(".255", StringComparison.Ordinal))
                        {
                            continue;
                        }

                        var mac = string.Join("-", macBytes.Select(value => value.ToString("X2")));
                        result[address.ToString()] = mac;
                    }

                    return result;
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException
                                       or EntryPointNotFoundException
                                       or OutOfMemoryException)
        {
        }

        return result;
    }

    private static string GatewayMac(IReadOnlyDictionary<string, string> arp)
    {
        try
        {
            var gateway = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up)
                .SelectMany(adapter => adapter.GetIPProperties().GatewayAddresses)
                .Select(address => address.Address)
                .FirstOrDefault(address => address is not null
                    && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                    && !address.Equals(System.Net.IPAddress.Any));

            return gateway is not null && arp.TryGetValue(gateway.ToString(), out var mac) ? mac : string.Empty;
        }
        catch (NetworkInformationException)
        {
            return string.Empty;
        }
    }

    private static double IdleSeconds()
    {
        var info = new LastInputInfo { cbSize = (uint)Marshal.SizeOf<LastInputInfo>() };
        if (!GetLastInputInfo(ref info))
            return 0;

        return unchecked(Environment.TickCount - (int)info.dwTime) / 1000.0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LastInputInfo
    {
        public uint cbSize;
        public uint dwTime;
    }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LastInputInfo plii);

    [DllImport("iphlpapi.dll")]
    private static extern int GetIpNetTable(IntPtr table, ref int size, bool order);

    public void Dispose() => Stop();
}
