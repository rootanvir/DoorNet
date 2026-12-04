using System.Diagnostics;
using System.Globalization;
using System.Net.NetworkInformation;

namespace DoorNet.Capture;

/// <summary>One access point / BSSID seen in a Wi-Fi scan.</summary>
public sealed record WifiNetwork(
    string Ssid,
    string Bssid,
    int SignalPercent,
    int Channel,
    string Band,
    string RadioType,
    string Authentication,
    string Encryption,
    bool IsConnected)
{
    public string SecurityText
    {
        get
        {
            var auth = string.IsNullOrWhiteSpace(Authentication) ? "Open" : Authentication;
            return string.IsNullOrWhiteSpace(Encryption) || Encryption == "None"
                ? auth
                : $"{auth} · {Encryption}";
        }
    }
}

/// <summary>The visible networks and the state of the adapter that saw them.</summary>
public sealed record WifiScanResult(
    string InterfaceName,
    string State,
    string ConnectedSsid,
    IReadOnlyList<WifiNetwork> Networks,
    TimeSpan Duration,
    string? Note);

/// <summary>
/// Lists visible Wi-Fi networks through netsh, which keeps the scan unprivileged and does
/// not require the Windows Runtime Wi-Fi APIs (those need location permission on newer
/// Windows builds). One row is produced per BSSID, so mesh and multi-band networks show
/// each radio separately.
/// </summary>
public sealed class WifiScanner
{
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(12);

    public async Task<WifiScanResult> ScanAsync(CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();

        var interfaces = await RunNetshAsync("wlan show interfaces", cancellationToken).ConfigureAwait(false);
        var networks = await RunNetshAsync("wlan show networks mode=bssid", cancellationToken).ConfigureAwait(false);

        stopwatch.Stop();
        return Parse(networks, interfaces, stopwatch.Elapsed);
    }

    /// <summary>Reports whether a wireless adapter exists and is currently up.</summary>
    public static ScannerAvailability GetAvailability()
    {
        try
        {
            var adapters = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
                .ToArray();

            if (adapters.Length == 0)
                return new ScannerAvailability("Off", false, "No Wi-Fi adapter");

            if (adapters.Any(adapter => adapter.OperationalStatus == OperationalStatus.Up))
                return new ScannerAvailability("On", true, "Wi-Fi adapter up");

            return new ScannerAvailability("Off", false, "Wi-Fi adapter down");
        }
        catch (NetworkInformationException)
        {
            return new ScannerAvailability("Off", false, "Wi-Fi unavailable");
        }
    }

    /// <summary>Parses the two netsh listings; public so the table logic stays unit-testable.</summary>
    public static WifiScanResult Parse(string networksOutput, string interfacesOutput, TimeSpan duration)
    {
        var adapter = ParseInterface(interfacesOutput);

        var raw = new List<ParsedNetwork>();
        var ssid = string.Empty;
        var authentication = string.Empty;
        var encryption = string.Empty;
        var interfaceName = adapter.Name;
        ParsedNetwork? pending = null;

        void Flush()
        {
            if (pending is not null)
                raw.Add(pending);

            pending = null;
        }

        foreach (var line in networksOutput.Split('\n'))
        {
            var text = line.Trim();
            if (text.Length == 0)
                continue;

            if (text.StartsWith("Interface name", StringComparison.OrdinalIgnoreCase))
            {
                var value = AfterColon(text);
                if (value.Length > 0)
                    interfaceName = value;

                continue;
            }

            if (text.StartsWith("SSID ", StringComparison.OrdinalIgnoreCase) && text.Contains(':'))
            {
                Flush();
                ssid = AfterColon(text);
                authentication = string.Empty;
                encryption = string.Empty;
                continue;
            }

            if (text.StartsWith("Authentication", StringComparison.OrdinalIgnoreCase))
            {
                authentication = AfterColon(text);
                continue;
            }

            if (text.StartsWith("Encryption", StringComparison.OrdinalIgnoreCase))
            {
                encryption = AfterColon(text);
                continue;
            }

            if (text.StartsWith("BSSID ", StringComparison.OrdinalIgnoreCase))
            {
                Flush();
                pending = new ParsedNetwork(
                    ssid,
                    AfterColon(text),
                    0,
                    0,
                    string.Empty,
                    authentication,
                    encryption);
                continue;
            }

            if (pending is null)
                continue;

            if (text.StartsWith("Signal", StringComparison.OrdinalIgnoreCase))
            {
                pending = pending with { Signal = ParsePercent(AfterColon(text)) };
            }
            else if (text.StartsWith("Radio type", StringComparison.OrdinalIgnoreCase))
            {
                pending = pending with { Radio = AfterColon(text) };
            }
            else if (text.StartsWith("Channel", StringComparison.OrdinalIgnoreCase))
            {
                pending = pending with { Channel = ParseInt(AfterColon(text)) };
            }
        }

        Flush();

        var connectedBssid = adapter.Bssid;
        var connectedSsid = adapter.Ssid;

        var networks = raw
            .Select(network =>
            {
                var connected =
                    (connectedBssid.Length > 0 && string.Equals(network.Bssid, connectedBssid, StringComparison.OrdinalIgnoreCase))
                    || (connectedBssid.Length == 0 && connectedSsid.Length > 0
                        && string.Equals(network.Ssid, connectedSsid, StringComparison.OrdinalIgnoreCase));

                return new WifiNetwork(
                    network.Ssid.Length == 0 ? "(hidden network)" : network.Ssid,
                    network.Bssid,
                    network.Signal,
                    network.Channel,
                    BandFor(network.Channel),
                    network.Radio,
                    network.Authentication,
                    network.Encryption,
                    connected);
            })
            .OrderByDescending(network => network.IsConnected)
            .ThenByDescending(network => network.SignalPercent)
            .ThenBy(network => network.Ssid, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return new WifiScanResult(
            interfaceName,
            adapter.State,
            connectedSsid,
            networks,
            duration,
            NoteFor(networks.Length, networksOutput, interfacesOutput));
    }

    private static InterfaceInfo ParseInterface(string output)
    {
        var name = "Wi-Fi";
        var state = string.Empty;
        var ssid = string.Empty;
        var bssid = string.Empty;

        foreach (var raw in output.Split('\n'))
        {
            var text = raw.Trim();
            if (text.Length == 0)
                continue;

            var colon = text.IndexOf(':');
            if (colon <= 0)
                continue;

            var key = text[..colon].Trim();
            var value = text[(colon + 1)..].Trim();

            switch (key)
            {
                case "Name":
                    name = value;
                    break;
                case "State":
                    state = value;
                    break;
                case "SSID":
                    ssid = value;
                    break;
                case "BSSID":
                    bssid = value;
                    break;
            }
        }

        return new InterfaceInfo(name, state, ssid, bssid);
    }

    private static string? NoteFor(int count, string networksOutput, string interfacesOutput)
    {
        if (count > 0)
            return null;

        var combined = $"{networksOutput}\n{interfacesOutput}";

        if (combined.Contains("not running", StringComparison.OrdinalIgnoreCase))
            return "The WLAN AutoConfig service is not running.";

        if (combined.Contains("no wireless interface", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("There is no wireless interface", StringComparison.OrdinalIgnoreCase))
        {
            return "No wireless adapter was found.";
        }

        return "No wireless networks are currently visible.";
    }

    private static string BandFor(int channel) => channel switch
    {
        <= 0 => "—",
        <= 14 => "2.4 GHz",
        >= 193 => "6 GHz",
        _ => "5 GHz"
    };

    private static string AfterColon(string text)
    {
        var colon = text.IndexOf(':');
        return colon < 0 ? string.Empty : text[(colon + 1)..].Trim();
    }

    private static int ParsePercent(string text)
    {
        var trimmed = text.Trim().TrimEnd('%').Trim();
        return int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value)
            ? Math.Clamp(value, 0, 100)
            : 0;
    }

    private static int ParseInt(string text) =>
        int.TryParse(text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value)
            ? value
            : 0;

    private static async Task<string> RunNetshAsync(string arguments, CancellationToken cancellationToken)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo("netsh", arguments)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };

        process.Start();

        var output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var error = process.StandardError.ReadToEndAsync(cancellationToken);

        try
        {
            await process.WaitForExitAsync(cancellationToken)
                .WaitAsync(CommandTimeout, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
            }

            throw new TimeoutException("The Wi-Fi scan timed out.");
        }

        var text = await output.ConfigureAwait(false);
        if (text.Length > 0)
            return text;

        return await error.ConfigureAwait(false);
    }

    private sealed record InterfaceInfo(string Name, string State, string Ssid, string Bssid);

    private sealed record ParsedNetwork(
        string Ssid,
        string Bssid,
        int Signal,
        int Channel,
        string Radio,
        string Authentication,
        string Encryption);
}
