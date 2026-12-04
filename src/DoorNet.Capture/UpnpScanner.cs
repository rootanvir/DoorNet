using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace DoorNet.Capture;

/// <summary>A device that answered an SSDP M-SEARCH, before its description is fetched.</summary>
public sealed record UpnpSearchResponse(
    string Address,
    string Location,
    string Server,
    string SearchTarget,
    string UniqueServiceName);

/// <summary>A UPnP device enriched from its device-description document.</summary>
public sealed record UpnpDevice(
    string Address,
    string Name,
    string Manufacturer,
    string Model,
    string DeviceType,
    string Server,
    string Location);

/// <summary>Progress while listening for SSDP replies.</summary>
public sealed record UpnpScanProgress(TimeSpan Elapsed, int Found);

/// <summary>Devices discovered on the local network via UPnP/SSDP.</summary>
public sealed record UpnpScanResult(
    IReadOnlyList<UpnpDevice> Devices,
    TimeSpan Duration,
    string? Note);

/// <summary>
/// Discovers UPnP devices with an SSDP M-SEARCH to 239.255.255.250:1900, then reads each
/// device's description XML for a friendly name, manufacturer and model. This is the same
/// discovery used by Windows' "Network" view, so it finds routers, TVs, consoles, printers
/// and media servers without opening a port scan.
/// </summary>
public sealed class UpnpScanner
{
    private static readonly IPEndPoint SsdpEndpoint =
        new(IPAddress.Parse("239.255.255.250"), 1900);

    public static readonly TimeSpan DefaultDuration = TimeSpan.FromSeconds(4);

    private static readonly string SearchRequest =
        "M-SEARCH * HTTP/1.1\r\n" +
        "HOST: 239.255.255.250:1900\r\n" +
        "MAN: \"ssdp:discover\"\r\n" +
        "MX: 2\r\n" +
        "ST: upnp:rootdevice\r\n" +
        "\r\n";

    public async Task<UpnpScanResult> ScanAsync(
        TimeSpan? duration = null,
        IProgress<UpnpScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var window = duration ?? DefaultDuration;
        if (window <= TimeSpan.Zero)
            window = DefaultDuration;

        var stopwatch = Stopwatch.StartNew();
        var responses = new ConcurrentDictionary<string, UpnpSearchResponse>(StringComparer.OrdinalIgnoreCase);

        using var udp = new UdpClient(AddressFamily.InterNetwork);
        var payload = Encoding.ASCII.GetBytes(SearchRequest);

        await udp.SendAsync(payload.AsMemory(), SsdpEndpoint, cancellationToken).ConfigureAwait(false);

        using var receiveTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        receiveTimeout.CancelAfter(window);

        try
        {
            while (true)
            {
                var packet = await udp.ReceiveAsync(receiveTimeout.Token).ConfigureAwait(false);
                var text = Encoding.ASCII.GetString(packet.Buffer);
                var response = ParseResponse(text, packet.RemoteEndPoint.Address.ToString());
                if (response is null || response.Location.Length == 0)
                    continue;

                responses.TryAdd(response.Location, response);
                progress?.Report(new UpnpScanProgress(stopwatch.Elapsed, responses.Count));
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // The discovery window closed; that is the normal end of the listen loop.
        }

        // Description fetches are parallel and limited so one slow device cannot hold the scan.
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
        var targets = responses.Values.Take(32).ToArray();

        var devices = await Task.WhenAll(
                targets.Select(response => DescribeAsync(http, response, cancellationToken)))
            .ConfigureAwait(false);

        stopwatch.Stop();

        var ordered = devices
            .OrderBy(device => device.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(device => device.Address, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return new UpnpScanResult(
            ordered,
            stopwatch.Elapsed,
            ordered.Length == 0
                ? "No UPnP devices answered. Multicast may be blocked, or the network may have no UPnP devices."
                : null);
    }

    /// <summary>Parses one SSDP response. Public so the header handling stays unit-testable.</summary>
    public static UpnpSearchResponse? ParseResponse(string text, string remoteAddress)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;

        var lines = text.Replace("\r\n", "\n").Split('\n');
        if (lines.Length == 0
            || !lines[0].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 1; i < lines.Length; i++)
        {
            var colon = lines[i].IndexOf(':');
            if (colon <= 0)
                continue;

            var key = lines[i][..colon].Trim();
            var value = lines[i][(colon + 1)..].Trim();
            if (key.Length > 0)
                headers[key] = value;
        }

        if (!headers.TryGetValue("LOCATION", out var location)
            || !Uri.TryCreate(location, UriKind.Absolute, out _))
        {
            return null;
        }

        headers.TryGetValue("SERVER", out var server);
        headers.TryGetValue("ST", out var searchTarget);
        headers.TryGetValue("USN", out var uniqueServiceName);

        return new UpnpSearchResponse(
            remoteAddress,
            location,
            server ?? string.Empty,
            searchTarget ?? string.Empty,
            uniqueServiceName ?? string.Empty);
    }

    private static async Task<UpnpDevice> DescribeAsync(
        HttpClient http,
        UpnpSearchResponse response,
        CancellationToken cancellationToken)
    {
        var address = AddressOf(response);

        try
        {
            var xml = await http.GetStringAsync(response.Location, cancellationToken).ConfigureAwait(false);
            var document = XDocument.Parse(xml);
            var device = document.Descendants()
                .FirstOrDefault(element => element.Name.LocalName == "device");

            string Element(string name) =>
                device?.Elements()
                    .FirstOrDefault(element => element.Name.LocalName == name)
                    ?.Value.Trim() ?? string.Empty;

            var name = Element("friendlyName");
            var manufacturer = Element("manufacturer");
            var model = Element("modelName");
            var type = ShortenDeviceType(Element("deviceType"));

            return new UpnpDevice(
                address,
                name.Length > 0 ? name : "UPnP device",
                manufacturer,
                model,
                type.Length > 0 ? type : "UPnP device",
                response.Server,
                response.Location);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException
            or XmlException or InvalidOperationException or UriFormatException)
        {
            return new UpnpDevice(
                address,
                "UPnP device",
                string.Empty,
                string.Empty,
                "UPnP device",
                response.Server,
                response.Location);
        }
    }

    private static string AddressOf(UpnpSearchResponse response)
    {
        if (Uri.TryCreate(response.Location, UriKind.Absolute, out var uri))
            return uri.Host;

        return response.Address;
    }

    private static string ShortenDeviceType(string value)
    {
        if (value.Length == 0)
            return string.Empty;

        var parts = value.Split(':');
        return parts.Length >= 2 ? parts[^2] : value;
    }
}
