using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using PacketDotNet;
using SharpPcap;

namespace DoorNet.Capture;

/// <summary>One readable network flow assembled from captured packets.</summary>
public sealed record PacketFlow(
    string Key,
    string Kind,
    string Protocol,
    string Process,
    string Local,
    string Remote,
    string Host,
    string Method,
    string Path,
    string Status,
    string ContentType,
    string RequestHeaders,
    string RequestBody,
    string ResponseHeaders,
    string ResponseBody,
    int RequestBytes,
    int ResponseBytes,
    int Packets,
    long DurationMs,
    DateTimeOffset FirstSeen,
    DateTimeOffset LastSeen,
    bool Encrypted,
    string Note);

/// <summary>
/// Live flow inspector over Npcap. It assembles packets into readable flows, parses DNS,
/// TLS ClientHello SNI and plain HTTP (headers plus JSON/form bodies). HTTPS and QUIC remain
/// encrypted; the inspector says so instead of pretending to decode them.
/// </summary>
public sealed class PacketCaptureSource
{
    private readonly object _gate = new();
    private readonly ConcurrentDictionary<string, FlowState> _flows = new(StringComparer.Ordinal);
    private readonly ConnectionTableSource _connections = new();
    private readonly HashSet<IPAddress> _localAddresses = [];
    private readonly HashSet<int> _listeningPorts = [];
    private readonly Dictionary<string, string> _processByConnection = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _processByLocalPort = new(StringComparer.Ordinal);

    private readonly List<ILiveDevice> _devices = [];
    private DateTimeOffset _lastProcessRefresh = DateTimeOffset.MinValue;
    private long _packetCount;

    public bool IsRunning { get; private set; }
    public string AdapterText { get; private set; } = "—";
    public string? LastError { get; private set; }
    public long PacketCount => Interlocked.Read(ref _packetCount);
    public int FlowCount => _flows.Count;

    public void Start()
    {
        if (IsRunning)
            return;

        var network = ActiveNetwork.Find()
            ?? throw new InvalidOperationException("No active network adapter was found.");

        _localAddresses.Clear();
        _localAddresses.Add(IPAddress.Loopback);
        _localAddresses.Add(IPAddress.IPv6Loopback);

        foreach (var adapter in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            foreach (var address in adapter.GetIPProperties().UnicastAddresses)
                _localAddresses.Add(address.Address);
        }

        var devices = CaptureDeviceList.Instance;
        var active = devices.FirstOrDefault(device =>
                         string.Equals(device.Description, network.Adapter.Description,
                             StringComparison.OrdinalIgnoreCase))
                     ?? devices.FirstOrDefault(device =>
                         device.Name.Contains(network.Adapter.Id, StringComparison.OrdinalIgnoreCase))
                     ?? devices.FirstOrDefault(device =>
                         device.MacAddress?.ToString().Equals(
                             network.Adapter.GetPhysicalAddress().ToString(),
                             StringComparison.OrdinalIgnoreCase) == true);

        if (active is null)
            throw new InvalidOperationException("Npcap did not expose the active adapter.");

        var selected = new List<ILiveDevice> { active };

        // Localhost traffic never reaches the Wi-Fi/Ethernet adapter, and VM/Docker traffic
        // often uses a virtual switch. Capture those too so local login forms are visible.
        AddIfPresent(selected, devices, device =>
            device.Name.Contains("NPF_Loopback", StringComparison.OrdinalIgnoreCase)
            || device.Description.Contains("loopback", StringComparison.OrdinalIgnoreCase));

        AddIfPresent(selected, devices, device =>
            device.Description.Contains("VMware", StringComparison.OrdinalIgnoreCase)
            || device.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase)
            || device.Description.Contains("VirtualBox", StringComparison.OrdinalIgnoreCase)
            || device.Description.Contains("WSL", StringComparison.OrdinalIgnoreCase));

        var opened = new List<ILiveDevice>();
        foreach (var device in selected)
        {
            try
            {
                device.Open(new DeviceConfiguration
                {
                    Mode = DeviceModes.Promiscuous,
                    ReadTimeout = 1000,
                    Snaplen = 65535
                });

                device.Filter = "tcp or udp";
                device.OnPacketArrival += OnPacketArrival;
                device.StartCapture();
                opened.Add(device);
            }
            catch (Exception ex) when (!ReferenceEquals(device, active))
            {
                // Optional loopback/virtual adapter could not be opened; keep the active one.
                LastError = ex.Message;
            }
        }

        if (opened.Count == 0)
            throw new InvalidOperationException("No capture adapter could be opened.");

        _devices.Clear();
        _devices.AddRange(opened);
        var primary = _devices[0].Description;
        AdapterText = _devices.Count == 1
            ? primary
            : $"{primary} + {_devices.Count - 1} extra adapter(s)";
        IsRunning = true;
        LastError = null;
    }

    public void Stop()
    {
        if (!IsRunning || _devices.Count == 0)
            return;

        IsRunning = false;

        foreach (var device in _devices)
        {
            device.OnPacketArrival -= OnPacketArrival;
            try
            {
                device.StopCapture();
                device.Close();
            }
            catch (Exception ex) when (ex is PcapException or InvalidOperationException or ObjectDisposedException)
            {
                LastError = ex.Message;
            }
        }

        _devices.Clear();
    }

    private static void AddIfPresent(
        List<ILiveDevice> selected,
        IReadOnlyList<ILiveDevice> devices,
        Func<ILiveDevice, bool> predicate)
    {
        foreach (var device in devices)
        {
            if (selected.Contains(device) || !predicate(device))
                continue;

            selected.Add(device);
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _flows.Clear();
            Interlocked.Exchange(ref _packetCount, 0);
        }
    }

    public IReadOnlyList<PacketFlow> Snapshot()
    {
        lock (_gate)
        {
            var cutoff = DateTimeOffset.Now.AddMinutes(-3);
            foreach (var (key, flow) in _flows)
            {
                if (flow.LastSeen < cutoff)
                    _flows.TryRemove(key, out _);
            }

            return _flows.Values
                .Select(flow => flow.ToRecord())
                .OrderByDescending(flow => flow.LastSeen)
                .Take(500)
                .ToArray();
        }
    }

    private void OnPacketArrival(object sender, PacketCapture capture)
    {
        try
        {
            var raw = capture.GetPacket();
            var packet = Packet.ParsePacket(raw.LinkLayerType, raw.Data);
            var ip = packet.Extract<IPPacket>();
            if (ip is null)
                return;

            var tcp = packet.Extract<TcpPacket>();
            var udp = packet.Extract<UdpPacket>();
            if (tcp is null && udp is null)
                return;

            var source = ip.SourceAddress;
            var destination = ip.DestinationAddress;
            var sourcePort = tcp?.SourcePort ?? udp!.SourcePort;
            var destinationPort = tcp?.DestinationPort ?? udp!.DestinationPort;

            var sourceLocal = _localAddresses.Contains(source);
            var destinationLocal = _localAddresses.Contains(destination);

            if (!sourceLocal && !destinationLocal)
                return;

            RefreshProcessesIfNeeded();

            // On loopback (or same-host virtual traffic) both ends are local. Prefer the
            // listening port as the server; if the connection table is not warm yet, the
            // lower port is almost always the server and the ephemeral port the client.
            var isOutbound = sourceLocal && destinationLocal
                ? IsLoopbackOutbound(sourcePort, destinationPort)
                : sourceLocal;

            var local = isOutbound ? source : destination;
            var remote = isOutbound ? destination : source;
            var localPort = isOutbound ? sourcePort : destinationPort;
            var remotePort = isOutbound ? destinationPort : sourcePort;
            var protocol = tcp is not null ? "TCP" : "UDP";
            var payload = tcp?.PayloadData ?? udp?.PayloadData ?? [];

            Interlocked.Increment(ref _packetCount);

            var key = $"{protocol}|{local}:{localPort}|{remote}:{remotePort}";
            FlowState flow;

            lock (_gate)
            {
                if (!_flows.TryGetValue(key, out var existing))
                {
                    flow = new FlowState
                    {
                        Key = key,
                        Protocol = protocol,
                        Local = $"{local}:{localPort}",
                        Remote = $"{remote}:{remotePort}",
                        LocalPort = localPort,
                        RemotePort = remotePort,
                        RemoteAddress = remote.ToString(),
                        FirstSeen = DateTimeOffset.Now
                    };
                    _flows[key] = flow;
                }
                else
                {
                    flow = existing;
                }

                flow.LastSeen = DateTimeOffset.Now;
                flow.Packets++;

                if (isOutbound)
                    flow.RequestBytes += payload.Length;
                else
                    flow.ResponseBytes += payload.Length;

                flow.Process = ResolveProcess(protocol, localPort, remote.ToString(), remotePort);
            }

            if (payload.Length == 0)
                return;

            if (tcp is not null)
                ProcessTcp(flow, payload, isOutbound);
            else
                ProcessUdp(flow, payload, isOutbound);
        }
        catch (Exception ex) when (ex is PcapException or InvalidOperationException or ObjectDisposedException
            or ArgumentException)
        {
            LastError = ex.Message;
        }
    }

    private bool IsLoopbackOutbound(int sourcePort, int destinationPort)
    {
        var sourceListening = _listeningPorts.Contains(sourcePort);
        var destinationListening = _listeningPorts.Contains(destinationPort);

        if (sourceListening && !destinationListening)
            return false;

        if (destinationListening && !sourceListening)
            return true;

        // Both/neither known: the lower port is the server in normal local setups.
        return sourcePort > destinationPort;
    }

    private void ProcessTcp(FlowState flow, byte[] payload, bool outbound)
    {
        if (flow.Kind == "TLS")
        {
            return;
        }

        if (TryReadTlsSni(payload, out var sni))
        {
            flow.Kind = "TLS";
            flow.Encrypted = true;
            flow.Host = sni;
            flow.Note = "Encrypted TLS — request and response bodies are not readable from packets.";
            return;
        }

        if (flow.RemotePort is 443 or 8443 || flow.LocalPort is 443 or 8443)
        {
            flow.Kind = "TLS";
            flow.Encrypted = true;
            if (flow.Host.Length == 0)
                flow.Host = flow.Remote;
            flow.Note = "Encrypted TLS — request and response bodies are not readable from packets.";
            return;
        }

        if (LooksLikeHttp(payload))
        {
            flow.Kind = "HTTP";
            var httpOutbound = !Encoding.Latin1.GetString(payload, 0, Math.Min(payload.Length, 5))
                .StartsWith("HTTP/", StringComparison.Ordinal);
            AppendHttp(flow, payload, httpOutbound);
            return;
        }

        if (flow.Kind.Length == 0)
            flow.Kind = "TCP";
    }

    private void ProcessUdp(FlowState flow, byte[] payload, bool outbound)
    {
        if (flow.RemotePort == 53 || flow.LocalPort == 53)
        {
            if (TryParseDns(payload, out var name, out var queryType, out var answers, out var isResponse))
            {
                flow.Kind = "DNS";
                flow.Host = name;
                flow.Method = queryType;
                flow.Status = isResponse ? "Response" : "Query";
                flow.RequestBody = isResponse ? string.Empty : $"Query {name} {queryType}";
                flow.ResponseBody = isResponse ? answers : string.Empty;
                flow.Note = "DNS query/answer captured.";
                if (flow.Process == "Unknown")
                    flow.Process = "DNS resolver";
            }
            else
            {
                flow.Kind = "DNS";
            }

            return;
        }

        if (flow.RemotePort == 443 || flow.LocalPort == 443)
        {
            flow.Kind = "QUIC";
            flow.Encrypted = true;
            flow.Host = flow.Remote;
            flow.Note = "QUIC/UDP 443 is encrypted — payload is not readable from packets.";
            return;
        }

        if (flow.Kind.Length == 0)
            flow.Kind = "UDP";
    }

    private static bool LooksLikeHttp(byte[] payload)
    {
        if (payload.Length < 5)
            return false;

        var text = Encoding.Latin1.GetString(payload, 0, Math.Min(payload.Length, 12));
        return text.StartsWith("GET ", StringComparison.Ordinal)
               || text.StartsWith("POST ", StringComparison.Ordinal)
               || text.StartsWith("PUT ", StringComparison.Ordinal)
               || text.StartsWith("PATCH ", StringComparison.Ordinal)
               || text.StartsWith("DELETE ", StringComparison.Ordinal)
               || text.StartsWith("HEAD ", StringComparison.Ordinal)
               || text.StartsWith("OPTIONS ", StringComparison.Ordinal)
               || text.StartsWith("HTTP/", StringComparison.Ordinal);
    }

    private static void AppendHttp(FlowState flow, byte[] payload, bool outbound)
    {
        var buffer = outbound ? flow.RequestBuffer : flow.ResponseBuffer;
        buffer.AddRange(payload);

        if (buffer.Count > 512 * 1024)
            buffer.Clear();

        while (buffer.Count > 0)
        {
            var data = buffer.ToArray();
            var headerEnd = FindHeaderEnd(data);
            if (headerEnd < 0)
                return;

            var headersText = Encoding.Latin1.GetString(data, 0, headerEnd);
            var lines = headersText.Split("\r\n", StringSplitOptions.None);
            if (lines.Length == 0)
            {
                buffer.Clear();
                return;
            }

            var headers = ParseHeaders(lines);
            var firstLine = lines[0];

            // Publish the request/response line and headers immediately. The body may arrive
            // in a later packet, be chunked, or never arrive after an early server response;
            // the user should still see the request data in the inspector.
            if (outbound)
            {
                flow.Method = ReadRequestMethod(firstLine);
                flow.Path = ReadRequestPath(firstLine);
                flow.RequestHeaders = Truncate(headersText, 8192);
                flow.Host = headers.TryGetValue("host", out var host) ? host : flow.Host;
                flow.ContentType = headers.TryGetValue("content-type", out var requestType)
                    ? requestType
                    : flow.ContentType;
            }
            else
            {
                flow.Status = ReadStatus(firstLine);
                flow.ResponseHeaders = Truncate(headersText, 8192);
                if (headers.TryGetValue("content-type", out var responseType))
                    flow.ContentType = responseType;
            }

            var contentLength = ReadContentLength(headers);
            var chunked = headers.TryGetValue("transfer-encoding", out var encoding)
                          && encoding.Contains("chunked", StringComparison.OrdinalIgnoreCase);

            byte[] body;
            var consumed = headerEnd + 4;

            if (chunked)
            {
                if (!TryDecodeChunked(data, consumed, out body, out var chunkBytes))
                    return;

                consumed += chunkBytes;
            }
            else if (contentLength > 0)
            {
                if (contentLength > 512 * 1024)
                {
                    body = [];
                    consumed = headerEnd + 4;
                    buffer.Clear();
                }
                else
                {
                    if (data.Length < consumed + contentLength)
                        return;

                    body = data.AsSpan(consumed, contentLength).ToArray();
                    consumed += contentLength;
                }
            }
            else
            {
                body = [];
            }

            var bodyText = DecodeBody(headers, body);

            if (outbound)
                flow.RequestBody = bodyText;
            else
                flow.ResponseBody = bodyText;

            buffer.RemoveRange(0, Math.Min(consumed, buffer.Count));
        }
    }

    private static Dictionary<string, string> ParseHeaders(string[] lines)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 1; i < lines.Length; i++)
        {
            var colon = lines[i].IndexOf(':');
            if (colon <= 0)
                continue;

            headers[lines[i][..colon].Trim()] = lines[i][(colon + 1)..].Trim();
        }

        return headers;
    }

    private static int ReadContentLength(Dictionary<string, string> headers) =>
        headers.TryGetValue("content-length", out var value)
        && int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var length)
            ? length
            : 0;

    private static bool TryDecodeChunked(byte[] data, int offset, out byte[] body, out int consumed)
    {
        body = [];
        consumed = 0;
        var position = offset;
        using var output = new MemoryStream();

        while (position < data.Length)
        {
            var lineEnd = IndexOf(data, "\r\n"u8.ToArray(), position);
            if (lineEnd < 0)
                return false;

            var sizeText = Encoding.Latin1.GetString(data, position, lineEnd - position).Trim();
            var semicolon = sizeText.IndexOf(';');
            if (semicolon >= 0)
                sizeText = sizeText[..semicolon];

            if (!int.TryParse(sizeText, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var size))
                return false;

            position = lineEnd + 2;

            if (size == 0)
            {
                var end = IndexOf(data, "\r\n"u8.ToArray(), position);
                consumed = (end >= 0 ? end + 2 : data.Length) - offset;
                body = output.ToArray();
                return true;
            }

            if (position + size + 2 > data.Length)
                return false;

            output.Write(data, position, size);
            position += size;

            if (position + 1 >= data.Length || data[position] != '\r' || data[position + 1] != '\n')
                return false;

            position += 2;
        }

        return false;
    }

    private static string DecodeBody(Dictionary<string, string> headers, byte[] body)
    {
        if (body.Length == 0)
            return string.Empty;

        try
        {
            if (headers.TryGetValue("content-encoding", out var encoding))
            {
                if (encoding.Contains("gzip", StringComparison.OrdinalIgnoreCase))
                {
                    using var input = new MemoryStream(body);
                    using var gzip = new System.IO.Compression.GZipStream(input, System.IO.Compression.CompressionMode.Decompress);
                    using var output = new MemoryStream();
                    gzip.CopyTo(output);
                    body = output.ToArray();
                }
                else if (encoding.Contains("deflate", StringComparison.OrdinalIgnoreCase))
                {
                    using var input = new MemoryStream(body);
                    using var deflate = new System.IO.Compression.DeflateStream(input, System.IO.Compression.CompressionMode.Decompress);
                    using var output = new MemoryStream();
                    deflate.CopyTo(output);
                    body = output.ToArray();
                }
                else if (encoding.Contains("br", StringComparison.OrdinalIgnoreCase))
                {
                    using var input = new MemoryStream(body);
                    using var brotli = new System.IO.Compression.BrotliStream(input, System.IO.Compression.CompressionMode.Decompress);
                    using var output = new MemoryStream();
                    brotli.CopyTo(output);
                    body = output.ToArray();
                }
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            return $"[compressed body: {body.Length} bytes]";
        }

        var text = Encoding.UTF8.GetString(body);
        var contentType = headers.TryGetValue("content-type", out var type) ? type : string.Empty;

        if (contentType.Contains("json", StringComparison.OrdinalIgnoreCase)
            || text.TrimStart().StartsWith('{')
            || text.TrimStart().StartsWith('['))
        {
            try
            {
                using var document = JsonDocument.Parse(text);
                text = JsonSerializer.Serialize(document, new JsonSerializerOptions { WriteIndented = true });
            }
            catch (JsonException)
            {
            }
        }

        return Truncate(text, 16 * 1024);
    }

    private static string ReadRequestMethod(string line)
    {
        var space = line.IndexOf(' ');
        return space > 0 ? line[..space] : string.Empty;
    }

    private static string ReadRequestPath(string line)
    {
        var first = line.IndexOf(' ');
        if (first < 0)
            return string.Empty;

        var second = line.IndexOf(' ', first + 1);
        return second > first ? line[(first + 1)..second] : line[(first + 1)..];
    }

    private static string ReadStatus(string line)
    {
        var parts = line.Split(' ', 3);
        return parts.Length >= 2 ? parts[1] : string.Empty;
    }

    private static bool TryReadTlsSni(byte[] payload, out string sni)
    {
        sni = string.Empty;

        if (payload.Length < 45 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01)
            return false;

        var position = 43; // record header (5) + handshake header (4) + version (2) + random (32)
        if (position >= payload.Length)
            return false;

        var sessionLength = payload[position++];
        position += sessionLength;
        if (position + 2 > payload.Length)
            return false;

        var cipherLength = (payload[position] << 8) | payload[position + 1];
        position += 2 + cipherLength;
        if (position >= payload.Length)
            return false;

        var compressionLength = payload[position++];
        position += compressionLength;
        if (position + 2 > payload.Length)
            return false;

        var extensionsLength = (payload[position] << 8) | payload[position + 1];
        position += 2;
        var end = Math.Min(payload.Length, position + extensionsLength);

        while (position + 4 <= end)
        {
            var type = (payload[position] << 8) | payload[position + 1];
            var length = (payload[position + 2] << 8) | payload[position + 3];
            position += 4;
            if (position + length > end)
                break;

            if (type == 0 && length >= 5)
            {
                var nameLength = (payload[position + 3] << 8) | payload[position + 4];
                if (position + 5 + nameLength <= end)
                {
                    sni = Encoding.ASCII.GetString(payload, position + 5, nameLength);
                    return sni.Length > 0;
                }
            }

            position += length;
        }

        return false;
    }

    private static bool TryParseDns(byte[] payload, out string name, out string queryType,
        out string answers, out bool isResponse)
    {
        name = string.Empty;
        queryType = string.Empty;
        answers = string.Empty;
        isResponse = false;

        if (payload.Length < 12)
            return false;

        isResponse = (payload[2] & 0x80) != 0;
        var questions = (payload[4] << 8) | payload[5];
        var answerCount = (payload[6] << 8) | payload[7];
        var position = 12;

        if (questions > 0)
        {
            name = ReadDnsName(payload, ref position);
            if (position + 4 <= payload.Length)
            {
                var type = (payload[position] << 8) | payload[position + 1];
                queryType = type switch
                {
                    1 => "A",
                    28 => "AAAA",
                    5 => "CNAME",
                    15 => "MX",
                    16 => "TXT",
                    _ => $"TYPE{type}"
                };
                position += 4;
            }
        }

        if (isResponse && answerCount > 0)
        {
            var list = new List<string>();
            for (var i = 0; i < answerCount && position < payload.Length; i++)
            {
                var answerName = ReadDnsName(payload, ref position);
                if (position + 10 > payload.Length)
                    break;

                var type = (payload[position] << 8) | payload[position + 1];
                var length = (payload[position + 8] << 8) | payload[position + 9];
                position += 10;
                if (position + length > payload.Length)
                    break;

                if (type == 1 && length == 4)
                    list.Add($"{answerName} A {new IPAddress(payload.AsSpan(position, 4))}");
                else if (type == 28 && length == 16)
                    list.Add($"{answerName} AAAA {new IPAddress(payload.AsSpan(position, 16))}");
                else if (type == 5)
                {
                    var namePosition = position;
                    list.Add($"{answerName} CNAME {ReadDnsName(payload, ref namePosition)}");
                }

                position += length;
            }

            answers = string.Join("\n", list);
        }

        return name.Length > 0;
    }

    private static string ReadDnsName(byte[] payload, ref int position)
    {
        var labels = new List<string>();
        var jumped = false;
        var returnPosition = -1;
        var safety = 0;

        while (position < payload.Length && safety++ < 64)
        {
            var length = payload[position];
            if (length == 0)
            {
                if (!jumped)
                    position++;

                break;
            }

            if ((length & 0xC0) == 0xC0)
            {
                if (position + 1 >= payload.Length)
                    break;

                var pointer = ((length & 0x3F) << 8) | payload[position + 1];
                if (!jumped)
                    returnPosition = position + 2;

                jumped = true;
                position = pointer;
                continue;
            }

            if (position + 1 + length > payload.Length)
                break;

            labels.Add(Encoding.ASCII.GetString(payload, position + 1, length));
            position += 1 + length;
        }

        if (jumped && returnPosition >= 0)
            position = returnPosition;

        return string.Join(".", labels);
    }

    private void RefreshProcessesIfNeeded()
    {
        var now = DateTimeOffset.UtcNow;
        if (now - _lastProcessRefresh < TimeSpan.FromSeconds(2))
            return;

        _lastProcessRefresh = now;
        _processByConnection.Clear();
        _processByLocalPort.Clear();
        _listeningPorts.Clear();

        try
        {
            foreach (var connection in _connections.Snapshot())
            {
                if (connection.IsListening)
                    _listeningPorts.Add(connection.LocalPort);

                var protocol = connection.ProtocolLabel;
                var connectionKey = $"{protocol}|{connection.LocalPort}|{connection.RemoteAddress}|{connection.RemotePort}";
                _processByConnection[connectionKey] = connection.ProcessName;
                _processByLocalPort.TryAdd($"{protocol}|{connection.LocalPort}", connection.ProcessName);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
        }
    }

    private string ResolveProcess(string protocol, int localPort, string remoteAddress, int remotePort)
    {
        if (_processByConnection.TryGetValue($"{protocol}|{localPort}|{remoteAddress}|{remotePort}", out var process))
            return process;

        return _processByLocalPort.TryGetValue($"{protocol}|{localPort}", out process)
            ? process
            : "Unknown";
    }

    private static int FindHeaderEnd(byte[] data)
    {
        for (var i = 0; i + 3 < data.Length; i++)
        {
            if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n')
                return i;
        }

        return -1;
    }

    private static int IndexOf(byte[] data, byte[] needle, int start)
    {
        for (var i = start; i + needle.Length <= data.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (data[i + j] == needle[j])
                    continue;

                match = false;
                break;
            }

            if (match)
                return i;
        }

        return -1;
    }

    private static string Truncate(string text, int max) =>
        text.Length <= max ? text : text[..max] + "\n…";

    private sealed class FlowState
    {
        public string Key = string.Empty;
        public string Protocol = string.Empty;
        public string Process = "Unknown";
        public string Local = string.Empty;
        public string Remote = string.Empty;
        public int LocalPort;
        public int RemotePort;
        public string RemoteAddress = string.Empty;
        public string Kind = string.Empty;
        public string Host = string.Empty;
        public string Method = string.Empty;
        public string Path = string.Empty;
        public string Status = string.Empty;
        public string ContentType = string.Empty;
        public string RequestHeaders = string.Empty;
        public string RequestBody = string.Empty;
        public string ResponseHeaders = string.Empty;
        public string ResponseBody = string.Empty;
        public string Note = string.Empty;
        public int RequestBytes;
        public int ResponseBytes;
        public int Packets;
        public bool Encrypted;
        public DateTimeOffset FirstSeen;
        public DateTimeOffset LastSeen;
        public readonly List<byte> RequestBuffer = new();
        public readonly List<byte> ResponseBuffer = new();

        public PacketFlow ToRecord() => new(
            Key,
            Kind.Length > 0 ? Kind : Protocol,
            Protocol,
            Process,
            Local,
            Remote,
            Host,
            Method,
            Path,
            Status,
            ContentType,
            RequestHeaders,
            RequestBody,
            ResponseHeaders,
            ResponseBody,
            RequestBytes,
            ResponseBytes,
            Packets,
            Math.Max(0, (long)(LastSeen - FirstSeen).TotalMilliseconds),
            FirstSeen,
            LastSeen,
            Encrypted,
            Note);
    }
}
