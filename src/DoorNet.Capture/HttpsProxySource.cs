using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Titanium.Web.Proxy;
using Titanium.Web.Proxy.EventArguments;
using Titanium.Web.Proxy.Http;
using Titanium.Web.Proxy.Models;

namespace DoorNet.Capture;

/// <summary>
/// Optional HTTPS interception proxy. It installs a DoorNet root certificate in the current
/// user's trust store, sets the Windows system proxy while running, and restores the previous
/// proxy settings on stop. This is the only way to read HTTPS request/response bodies from
/// applications that honor the system proxy and do not pin certificates.
/// </summary>
public sealed class HttpsProxySource
{
    private const string ProxyRegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionRefresh = 37;
    private const int InternetOptionSettingsChanged = 39;

    private static readonly string BackupPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "DoorNet",
        "https-proxy-backup.json");

    private readonly object _gate = new();
    private readonly ConcurrentDictionary<Guid, ProxyFlowState> _flows = new();
    private readonly ConnectionTableSource _connections = new();
    private readonly Dictionary<int, string> _processByLocalPort = new();

    private ProxyServer? _proxy;
    private ExplicitProxyEndPoint? _endPoint;
    private ProxySettingsSnapshot? _originalProxy;
    private string? _rootThumbprint;
    private DateTimeOffset _lastProcessRefresh = DateTimeOffset.MinValue;
    private DateTimeOffset _lastBrowserTrustRefresh = DateTimeOffset.MinValue;

    /// <summary>
    /// When true, Stop leaves the interception certificate trusted so browsers that were already
    /// running keep working and the next Start does not need a browser restart.
    /// </summary>
    public static bool KeepCertificateOnStop { get; set; }

    public bool IsRunning { get; private set; }
    public int Port { get; private set; }
    public string StatusText { get; private set; } =
        "HTTPS capture is off. Turning it on installs a local root certificate and sets the system proxy.";
    public string? BrowserTrustText { get; private set; }
    public string? LastError { get; private set; }
    public int FlowCount => _flows.Count;

    public void Start()
    {
        if (IsRunning)
            return;

        SaveProxySettings();

        var proxy = new ProxyServer();
        // Lab/vulnerable sites often use self-signed or expired certificates. The proxy still
        // presents DoorNet's own trusted certificate to the client; this only affects how the
        // upstream connection is validated.
        proxy.IgnoreServerCertificateErrors = true;
        proxy.BeforeRequest += OnBeforeRequest;
        proxy.BeforeResponse += OnBeforeResponse;

        var port = FindFreePort();
        var endPoint = new ExplicitProxyEndPoint(IPAddress.Loopback, port, decryptSsl: true);
        proxy.AddEndPoint(endPoint);

        proxy.CertificateManager.RootCertificateName = "DoorNet HTTPS Inspector";
        proxy.CertificateManager.EnsureRootCertificate(
            userTrustRootCertificate: true,
            machineTrustRootCertificate: false);
        _rootThumbprint = proxy.CertificateManager.RootCertificate?.Thumbprint;
        WriteBackup();

        // Firefox has its own trust store. Point it at the Windows store before the browser is
        // restarted, otherwise every intercepted site shows SEC_ERROR_UNKNOWN_ISSUER or a
        // MITM warning even though Windows itself trusts the certificate.
        if (_rootThumbprint is not null)
            FirefoxTrust.MarkCertificateInstalled(_rootThumbprint);
        BrowserTrustText = FirefoxTrust.Configure().Summary;

        proxy.Start();

        try
        {
            proxy.SetAsSystemHttpProxy(endPoint);
            proxy.SetAsSystemHttpsProxy(endPoint);
            NotifyProxyChanged();
        }
        catch
        {
            proxy.Stop();
            proxy.Dispose();
            RestoreProxySettings();
            throw;
        }

        _proxy = proxy;
        _endPoint = endPoint;
        Port = port;
        IsRunning = true;
        _lastBrowserTrustRefresh = DateTimeOffset.MinValue;
        LastError = null;
        StatusText = $"HTTPS capture on 127.0.0.1:{port} · root certificate trusted · system proxy set";
    }

    public void Stop(bool removeCertificate = true)
    {
        if (!IsRunning)
            return;

        IsRunning = false;

        try
        {
            _proxy?.Stop();
            _proxy?.Dispose();
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
        }

        _proxy = null;
        _endPoint = null;

        RestoreProxySettings();
        if (!removeCertificate && _rootThumbprint is not null)
        {
            StatusText = "HTTPS capture is off. System proxy restored; interception certificate kept installed.";
        }
        else
        {
            if (_rootThumbprint is not null)
            {
                CertificateStore.RemoveRoot(_rootThumbprint);
                FirefoxTrust.MarkCertificateRemoved();
            }
            _rootThumbprint = null;
            BrowserTrustText = null;
            StatusText = "HTTPS capture is off. System proxy restored; interception certificate removed.";
        }
    }

    /// <summary>
    /// Refreshes the Firefox trust hint at most every few seconds. Returns true when the text
    /// changed so the UI can raise a property notification.
    /// </summary>
    public bool RefreshBrowserTrust()
    {
        if (!IsRunning)
            return false;

        var now = DateTimeOffset.UtcNow;
        if (now - _lastBrowserTrustRefresh < TimeSpan.FromSeconds(5))
            return false;
        _lastBrowserTrustRefresh = now;

        var text = FirefoxTrust.DescribeStatus();
        if (string.Equals(text, BrowserTrustText, StringComparison.Ordinal))
            return false;

        BrowserTrustText = text;
        return true;
    }

    public void Clear()
    {
        lock (_gate)
        {
            _flows.Clear();
        }
    }

    public IReadOnlyList<PacketFlow> Snapshot()
    {
        lock (_gate)
        {
            return _flows.Values
                .Select(flow => flow.ToRecord())
                .OrderByDescending(flow => flow.LastSeen)
                .Take(500)
                .ToArray();
        }
    }

    private async Task OnBeforeRequest(object sender, SessionEventArgs args)
    {
        try
        {
            var request = args.HttpClient.Request;
            var uri = new Uri(request.Url);

            RefreshProcessesIfNeeded();
            var client = args.ClientRemoteEndPoint;
            var localPort = client.Port;
            var process = _processByLocalPort.TryGetValue(localPort, out var name) ? name : "Unknown";

            // Do not flood the inspector with DoorNet's own service requests.
            if (process.Contains("DoorNet", StringComparison.OrdinalIgnoreCase))
            {
                args.UserData = null;
                return;
            }

            var scheme = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ? "HTTPS" : "HTTP";
            var contentType = request.ContentType;
            var (body, isText) = await ReadRequestBodyAsync(args).ConfigureAwait(false);

            var state = new ProxyFlowState
            {
                Key = Guid.NewGuid().ToString("N"),
                Kind = scheme,
                Protocol = scheme,
                Process = process,
                Local = client.ToString(),
                Remote = uri.Authority,
                Host = uri.Authority,
                Method = request.Method,
                Path = uri.PathAndQuery,
                RequestHeaders = string.IsNullOrWhiteSpace(request.HeaderText)
                    ? BuildHeaders($"{request.Method} {uri.PathAndQuery}", request.Headers)
                    : request.HeaderText,
                RequestBody = isText ? Truncate(DecodeBody(body, contentType), 16 * 1024) : body,
                ContentType = contentType ?? string.Empty,
                RequestBytes = Encoding.UTF8.GetByteCount(body),
                FirstSeen = DateTimeOffset.Now,
                LastSeen = DateTimeOffset.Now,
                Note = scheme == "HTTPS"
                    ? "Decrypted by the DoorNet HTTPS proxy."
                    : "Plain HTTP through the DoorNet proxy."
            };

            args.UserData = state;

            lock (_gate)
            {
                _flows[Guid.Parse(state.Key)] = state;
            }
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
        }
    }

    private async Task OnBeforeResponse(object sender, SessionEventArgs args)
    {
        if (args.UserData is not ProxyFlowState state)
            return;

        try
        {
            var response = args.HttpClient.Response;
            var contentType = response.ContentType;
            var (body, isText) = await ReadResponseBodyAsync(args).ConfigureAwait(false);

            lock (_gate)
            {
                state.Status = response.StatusCode.ToString();
                state.ResponseHeaders = string.IsNullOrWhiteSpace(response.HeaderText)
                    ? BuildHeaders($"HTTP {response.StatusCode} {response.StatusDescription}", response.Headers)
                    : response.HeaderText;
                state.ResponseBody = isText ? Truncate(DecodeBody(body, contentType), 16 * 1024) : body;
                state.ContentType = state.ContentType.Length > 0
                    ? state.ContentType
                    : contentType ?? string.Empty;
                state.ResponseBytes = Encoding.UTF8.GetByteCount(body);
                state.LastSeen = DateTimeOffset.Now;
                state.DurationMs = (long)(state.LastSeen - state.FirstSeen).TotalMilliseconds;
                state.Packets = 1;
            }
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
        }
    }

    private static async Task<(string Body, bool IsText)> ReadRequestBodyAsync(SessionEventArgs args)
    {
        var request = args.HttpClient.Request;
        var contentType = string.IsNullOrWhiteSpace(request.ContentType) ? null : request.ContentType;
        var length = ReadContentLength(request.Headers);

        if (contentType is not null && !IsTextContent(contentType))
            return length > 0 ? ($"[binary request body: {length:N0} bytes]", false) : (string.Empty, false);

        // This is an upload. Do not turn a large binary request into a string just to sniff it.
        if (contentType is null && length > 2 * 1024 * 1024)
            return ($"[binary request body: {length:N0} bytes]", false);

        try
        {
            var text = await args.GetRequestBodyAsString().ConfigureAwait(false);
            if (contentType is null && LooksBinary(text))
                return ($"[binary request body: {Encoding.UTF8.GetByteCount(text):N0} bytes]", false);

            return (text, true);
        }
        catch (Exception)
        {
            return (string.Empty, true);
        }
    }

    private static async Task<(string Body, bool IsText)> ReadResponseBodyAsync(SessionEventArgs args)
    {
        var response = args.HttpClient.Response;
        var contentType = string.IsNullOrWhiteSpace(response.ContentType) ? null : response.ContentType;
        var length = ReadContentLength(response.Headers);

        if (contentType is not null && !IsTextContent(contentType))
            return length > 0 ? ($"[binary response body: {length:N0} bytes]", false) : (string.Empty, false);

        if (contentType is null && length > 2 * 1024 * 1024)
            return ($"[binary response body: {length:N0} bytes]", false);

        try
        {
            var text = await args.GetResponseBodyAsString().ConfigureAwait(false);
            if (contentType is null && LooksBinary(text))
                return ($"[binary response body: {Encoding.UTF8.GetByteCount(text):N0} bytes]", false);

            return (text, true);
        }
        catch (Exception)
        {
            return (string.Empty, true);
        }
    }

    /// <summary>Unknown content type: treat mostly control characters as binary.</summary>
    private static bool LooksBinary(string text)
    {
        if (text.Length == 0)
            return false;

        var control = 0;
        foreach (var c in text)
        {
            if (c == '\0' || (char.IsControl(c) && c != '\r' && c != '\n' && c != '\t'))
                control++;
        }

        return control > text.Length / 20;
    }

    private static bool IsTextContent(string? contentType) =>
        contentType is not null
        && (contentType.Contains("text", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("json", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("xml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("javascript", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("graphql", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("multipart/form-data", StringComparison.OrdinalIgnoreCase));

    private static long ReadContentLength(HeaderCollection headers)
    {
        var value = headers.GetHeaders("Content-Length")?.FirstOrDefault()?.Value;
        return long.TryParse(value, out var length) ? length : 0;
    }

    private static string BuildHeaders(string firstLine, IEnumerable<HttpHeader> headers)
    {
        var builder = new StringBuilder(firstLine);
        foreach (var header in headers)
            builder.Append("\r\n").Append(header.Name).Append(": ").Append(header.Value);

        return builder.ToString();
    }

    private void RefreshProcessesIfNeeded()
    {
        var now = DateTimeOffset.UtcNow;
        if (now - _lastProcessRefresh < TimeSpan.FromSeconds(2))
            return;

        _lastProcessRefresh = now;
        _processByLocalPort.Clear();

        try
        {
            foreach (var connection in _connections.Snapshot())
                _processByLocalPort.TryAdd(connection.LocalPort, connection.ProcessName);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
        }
    }

    private static string DecodeBody(string? body, string? contentType)
    {
        if (string.IsNullOrEmpty(body))
            return string.Empty;

        var text = body;
        var isText = contentType is not null
                     && (contentType.Contains("text", StringComparison.OrdinalIgnoreCase)
                         || contentType.Contains("json", StringComparison.OrdinalIgnoreCase)
                         || contentType.Contains("xml", StringComparison.OrdinalIgnoreCase)
                         || contentType.Contains("javascript", StringComparison.OrdinalIgnoreCase)
                         || contentType.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase)
                         || contentType.Contains("graphql", StringComparison.OrdinalIgnoreCase));

        var trimmed = text.TrimStart();
        if (!isText && !trimmed.StartsWith('{') && !trimmed.StartsWith('[') && !trimmed.StartsWith('<'))
            return $"[binary body: {Encoding.UTF8.GetByteCount(text):N0} bytes]";

        if ((contentType?.Contains("json", StringComparison.OrdinalIgnoreCase) == true
             || trimmed.StartsWith('{')
             || trimmed.StartsWith('[')))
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

        return text;
    }

    private static string Truncate(string text, int max) =>
        text.Length <= max ? text : text[..max] + "\n…";

    private static int FindFreePort()
    {
        for (var port = 8877; port < 8897; port++)
        {
            try
            {
                using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, port);
                listener.Start();
                listener.Stop();
                return port;
            }
            catch (System.Net.Sockets.SocketException)
            {
            }
        }

        throw new InvalidOperationException("No free local port was found for the HTTPS proxy.");
    }

    private void SaveProxySettings()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(ProxyRegistryPath);
            _originalProxy = new ProxySettingsSnapshot(
                key?.GetValue("ProxyEnable") is int enable ? enable : 0,
                key?.GetValue("ProxyServer") as string,
                key?.GetValue("ProxyOverride") as string,
                key?.GetValue("AutoConfigURL") as string);

            WriteBackup();
        }
        catch (Exception)
        {
            _originalProxy = new ProxySettingsSnapshot(0, null, null, null);
        }
    }

    private void WriteBackup()
    {
        if (_originalProxy is not { } original)
            return;

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(BackupPath)!);
            File.WriteAllText(BackupPath, JsonSerializer.Serialize(new ProxyBackup
            {
                ProcessId = Environment.ProcessId,
                Enable = original.Enable,
                Server = original.Server,
                Override = original.Override,
                AutoConfigUrl = original.AutoConfigUrl,
                RootThumbprint = _rootThumbprint
            }));
        }
        catch (Exception)
        {
        }
    }

    /// <summary>Restores proxy settings left behind if DoorNet was killed while intercepting.</summary>
    public static void RecoverAbandonedProxy()
    {
        try
        {
            if (!File.Exists(BackupPath))
                return;

            var backup = JsonSerializer.Deserialize<ProxyBackup>(File.ReadAllText(BackupPath));
            if (backup is null)
            {
                File.Delete(BackupPath);
                return;
            }

            if (backup.ProcessId > 0)
            {
                try
                {
                    var process = Process.GetProcessById(backup.ProcessId);
                    if (process.ProcessName.Contains("DoorNet", StringComparison.OrdinalIgnoreCase))
                        return;
                }
                catch (ArgumentException)
                {
                }
            }

            ApplyProxySettings(backup.Enable, backup.Server, backup.Override, backup.AutoConfigUrl);
            if (!KeepCertificateOnStop)
            {
                CertificateStore.RemoveRoot(backup.RootThumbprint);
                if (!string.IsNullOrWhiteSpace(backup.RootThumbprint))
                    FirefoxTrust.MarkCertificateRemoved();
            }
            File.Delete(BackupPath);
        }
        catch (Exception)
        {
        }
    }

    private void RestoreProxySettings()
    {
        if (_originalProxy is not { } original)
            return;

        try
        {
            ApplyProxySettings(original.Enable, original.Server, original.Override, original.AutoConfigUrl);
            File.Delete(BackupPath);
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
        }
    }

    private static void ApplyProxySettings(int enable, string? server, string? proxyOverride, string? autoConfigUrl)
    {
        using var key = Registry.CurrentUser.CreateSubKey(ProxyRegistryPath)
                        ?? throw new InvalidOperationException("The Internet Settings registry key could not be opened.");

        key.SetValue("ProxyEnable", enable, RegistryValueKind.DWord);

        if (server is { Length: > 0 })
            key.SetValue("ProxyServer", server, RegistryValueKind.String);
        else
            key.DeleteValue("ProxyServer", throwOnMissingValue: false);

        if (proxyOverride is { Length: > 0 })
            key.SetValue("ProxyOverride", proxyOverride, RegistryValueKind.String);
        else
            key.DeleteValue("ProxyOverride", throwOnMissingValue: false);

        if (autoConfigUrl is { Length: > 0 })
            key.SetValue("AutoConfigURL", autoConfigUrl, RegistryValueKind.String);
        else
            key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);

        NotifyProxyChanged();
    }

    private static void NotifyProxyChanged()
    {
        InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr internet, int option, IntPtr buffer, int bufferLength);

    private sealed record ProxySettingsSnapshot(int Enable, string? Server, string? Override, string? AutoConfigUrl);

    private sealed class ProxyBackup
    {
        public int ProcessId { get; set; }
        public int Enable { get; set; }
        public string? Server { get; set; }
        public string? Override { get; set; }
        public string? AutoConfigUrl { get; set; }
        public string? RootThumbprint { get; set; }
    }

    private sealed class ProxyFlowState
    {
        public string Key = string.Empty;
        public string Kind = string.Empty;
        public string Protocol = string.Empty;
        public string Process = "Unknown";
        public string Local = string.Empty;
        public string Remote = string.Empty;
        public string Host = string.Empty;
        public string Method = string.Empty;
        public string Path = string.Empty;
        public string Status = string.Empty;
        public string ContentType = string.Empty;
        public string RequestHeaders = string.Empty;
        public string RequestBody = string.Empty;
        public string ResponseHeaders = string.Empty;
        public string ResponseBody = string.Empty;
        public int RequestBytes;
        public int ResponseBytes;
        public int Packets;
        public long DurationMs;
        public DateTimeOffset FirstSeen;
        public DateTimeOffset LastSeen;
        public string Note = string.Empty;

        public PacketFlow ToRecord() => new(
            Key,
            Kind,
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
            DurationMs,
            FirstSeen,
            LastSeen,
            false,
            Note);
    }
}
