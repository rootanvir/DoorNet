using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Threading;
using DoorNet.App.Collections;
using DoorNet.Capture;
using DoorNet.Core.Formatting;

namespace DoorNet.App.ViewModels;

/// <summary>
/// The readable packet inspector: a live flow table plus request/response detail for plain
/// HTTP, DNS and TLS metadata. Encrypted HTTPS/QUIC payloads are clearly marked as unreadable.
/// </summary>
public sealed partial class MainViewModel
{
    private readonly PacketCaptureSource _packetCapture = new();
    private readonly HttpsProxySource _httpsProxy = new();
    private DispatcherTimer? _inspectorTimer;
    private IReadOnlyList<PacketFlow> _lastFlows = [];
    private bool _isInspectorRunning;
    private bool _isHttpsProxyBusy;
    private string _inspectorStatus = "Packet inspector is off.";
    private string _inspectorSummary = "Start capture to list readable flows.";
    private string _inspectorFilterText = string.Empty;
    private string _inspectorFilterKey = "all";
    private PacketFlowRow? _selectedPacketFlow;
    private string _inspectorFlowTitle = "Select a flow";
    private string _inspectorFlowMeta = "The inspector shows DNS, TLS server names and plain HTTP headers/bodies. HTTPS payloads stay encrypted.";
    private string _inspectorRequestHeaders = "—";
    private string _inspectorRequestBody = "—";
    private string _inspectorRequestFields = string.Empty;
    private string _inspectorResponseHeaders = "—";
    private string _inspectorResponseBody = "—";
    private string _inspectorFlowNote = "No flow selected.";

    public ObservableCollection<PacketFlowRow> PacketFlows { get; } = [];

    public RelayCommand StartInspectorCommand { get; private set; } = null!;
    public RelayCommand StopInspectorCommand { get; private set; } = null!;
    public RelayCommand ClearInspectorCommand { get; private set; } = null!;
    public RelayCommand<object?> SetInspectorFilterCommand { get; private set; } = null!;
    public RelayCommand ToggleHttpsProxyCommand { get; private set; } = null!;
    public RelayCommand CopyInspectorDetailCommand { get; private set; } = null!;

    public bool IsInspectorRunning
    {
        get => _isInspectorRunning;
        private set
        {
            if (!SetProperty(ref _isInspectorRunning, value))
                return;

            OnPropertyChanged(nameof(InspectorStartButtonEnabled));
            OnPropertyChanged(nameof(InspectorStopButtonEnabled));
        }
    }

    public bool InspectorStartButtonEnabled => !IsInspectorRunning;
    public bool InspectorStopButtonEnabled => IsInspectorRunning;
    public bool IsHttpsProxyRunning => _httpsProxy.IsRunning;
    public bool HttpsProxyButtonEnabled => !_isHttpsProxyBusy;
    public string HttpsProxyButtonText => IsHttpsProxyRunning ? "Stop HTTPS capture" : "Start HTTPS capture";
    public string HttpsProxyStatusText => _httpsProxy.LastError is { Length: > 0 } error
        ? $"{_httpsProxy.StatusText} · {error}"
        : _httpsProxy.StatusText;
    public string HttpsBrowserTrustText => _httpsProxy.BrowserTrustText ?? string.Empty;
    public bool HasHttpsBrowserTrustText => HttpsBrowserTrustText.Length > 0;
    public string InspectorStatusText { get => _inspectorStatus; private set => SetProperty(ref _inspectorStatus, value); }
    public string InspectorSummaryText { get => _inspectorSummary; private set => SetProperty(ref _inspectorSummary, value); }
    public string InspectorFilterText
    {
        get => _inspectorFilterText;
        set
        {
            if (SetProperty(ref _inspectorFilterText, value))
                RefreshInspectorRows();
        }
    }

    public PacketFlowRow? SelectedPacketFlow
    {
        get => _selectedPacketFlow;
        set
        {
            if (SetProperty(ref _selectedPacketFlow, value))
                UpdateInspectorDetail();
        }
    }

    public string InspectorFlowTitle { get => _inspectorFlowTitle; private set => SetProperty(ref _inspectorFlowTitle, value); }
    public string InspectorFlowMeta { get => _inspectorFlowMeta; private set => SetProperty(ref _inspectorFlowMeta, value); }
    public string InspectorRequestHeaders { get => _inspectorRequestHeaders; private set => SetProperty(ref _inspectorRequestHeaders, value); }
    public string InspectorRequestBody { get => _inspectorRequestBody; private set => SetProperty(ref _inspectorRequestBody, value); }

    public string InspectorRequestFields
    {
        get => _inspectorRequestFields;
        private set
        {
            if (SetProperty(ref _inspectorRequestFields, value))
                OnPropertyChanged(nameof(HasInspectorRequestFields));
        }
    }

    public bool HasInspectorRequestFields => _inspectorRequestFields.Length > 0;
    public string InspectorResponseHeaders { get => _inspectorResponseHeaders; private set => SetProperty(ref _inspectorResponseHeaders, value); }
    public string InspectorResponseBody { get => _inspectorResponseBody; private set => SetProperty(ref _inspectorResponseBody, value); }
    public string InspectorFlowNote { get => _inspectorFlowNote; private set => SetProperty(ref _inspectorFlowNote, value); }

    private void InitializeInspector()
    {
        HttpsProxySource.RecoverAbandonedProxy();

        StartInspectorCommand = new RelayCommand(StartInspector);
        StopInspectorCommand = new RelayCommand(StopInspector);
        ClearInspectorCommand = new RelayCommand(ClearInspector);
        SetInspectorFilterCommand = new RelayCommand<object?>(SetInspectorFilter);
        ToggleHttpsProxyCommand = new RelayCommand(ToggleHttpsProxy);
        CopyInspectorDetailCommand = new RelayCommand(CopyInspectorDetail);

        _inspectorTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(600)
        };
        _inspectorTimer.Tick += (_, _) => RefreshInspectorFromCapture();
    }

    private void StartInspector()
    {
        if (IsInspectorRunning)
            return;

        if (!Environment.IsPrivilegedProcess)
        {
            InspectorStatusText = "Administrator rights are required for Npcap capture. Restart DoorNet elevated.";
            return;
        }

        try
        {
            _packetCapture.Start();
            IsInspectorRunning = true;
            _inspectorTimer?.Start();
            UpdateInspectorRunningStatus();
            RefreshInspectorFromCapture();
        }
        catch (Exception ex)
        {
            InspectorStatusText = $"Capture could not start: {ex.Message}";
        }
    }

    private void StopInspector()
    {
        if (!IsInspectorRunning)
            return;

        _packetCapture.Stop();
        IsInspectorRunning = false;
        UpdateInspectorRunningStatus();
        StopInspectorTimerIfIdle();
        RefreshInspectorFromCapture();
    }

    private void ToggleHttpsProxy()
    {
        if (_isHttpsProxyBusy)
            return;

        if (IsHttpsProxyRunning)
        {
            _httpsProxy.Stop(removeCertificate: !_keepCertificateInstalled);
            OnProxyStateChanged();
            RefreshTrustStatuses();
            StopInspectorTimerIfIdle();
            return;
        }

        _isHttpsProxyBusy = true;
        OnPropertyChanged(nameof(HttpsProxyButtonEnabled));

        try
        {
            _httpsProxy.Start();
            _inspectorTimer?.Start();
            OnProxyStateChanged();
            RefreshTrustStatuses();
            RefreshInspectorFromCapture();
        }
        catch (Exception ex)
        {
            InspectorStatusText = $"HTTPS capture could not start: {ex.Message}";
        }
        finally
        {
            _isHttpsProxyBusy = false;
            OnPropertyChanged(nameof(HttpsProxyButtonEnabled));
            OnPropertyChanged(nameof(HttpsProxyStatusText));
        }
    }

    private void OnProxyStateChanged()
    {
        OnPropertyChanged(nameof(IsHttpsProxyRunning));
        OnPropertyChanged(nameof(HttpsProxyButtonText));
        OnPropertyChanged(nameof(HttpsProxyStatusText));
        OnPropertyChanged(nameof(HttpsBrowserTrustText));
        OnPropertyChanged(nameof(HasHttpsBrowserTrustText));
        OnPropertyChanged(nameof(ProxyStatusText));
        UpdateInspectorRunningStatus();
    }

    private void UpdateInspectorRunningStatus()
    {
        if (!IsInspectorRunning && !IsHttpsProxyRunning)
        {
            InspectorStatusText = "Packet inspector is off.";
            return;
        }

        var parts = new List<string>();
        if (IsInspectorRunning)
            parts.Add($"Npcap: {_packetCapture.AdapterText}");
        if (IsHttpsProxyRunning)
            parts.Add($"HTTPS proxy: 127.0.0.1:{_httpsProxy.Port}");

        InspectorStatusText = "Capturing · " + string.Join(" · ", parts);
    }

    private void StopInspectorTimerIfIdle()
    {
        if (!IsInspectorRunning && !IsHttpsProxyRunning)
            _inspectorTimer?.Stop();
    }

    private void ClearInspector()
    {
        _packetCapture.Clear();
        _httpsProxy.Clear();
        _lastFlows = [];
        PacketFlows.Clear();
        SelectedPacketFlow = null;
        InspectorSummaryText = "Cleared. Start capture to list flows.";
    }

    private void RefreshInspectorFromCapture()
    {
        if (!IsInspectorRunning && !IsHttpsProxyRunning)
            return;

        if (IsHttpsProxyRunning && _httpsProxy.RefreshBrowserTrust())
        {
            OnPropertyChanged(nameof(HttpsBrowserTrustText));
            OnPropertyChanged(nameof(HasHttpsBrowserTrustText));
        }

        var packetFlows = _packetCapture.Snapshot();
        if (IsHttpsProxyRunning && _httpsProxy.Port > 0)
        {
            packetFlows = packetFlows
                .Where(flow => !IsProxyHelperFlow(flow, _httpsProxy.Port))
                .ToArray();
        }

        var proxyFlows = _httpsProxy.Snapshot();

        _lastFlows = packetFlows
            .Concat(proxyFlows)
            .OrderByDescending(flow => flow.LastSeen)
            .Take(500)
            .ToArray();

        InspectorSummaryText =
            $"{_lastFlows.Count} flows · {_packetCapture.PacketCount:N0} packets · {proxyFlows.Count} decrypted";
        UpdateInspectorRunningStatus();
        RefreshInspectorRows();
    }

    private void RefreshInspectorRows()
    {
        var selectedKey = SelectedPacketFlow?.Key;

        var rows = _lastFlows
            .Where(MatchesInspectorFilter)
            .Select(ToPacketFlowRow)
            .ToList();

        RowSync.Apply(PacketFlows, rows, row => row.Key);

        if (selectedKey is { Length: > 0 })
        {
            var selected = PacketFlows.FirstOrDefault(row => row.Key == selectedKey);
            SelectedPacketFlow = selected ?? PreferredInspectorRow();
        }
        else if (SelectedPacketFlow is null)
        {
            SelectedPacketFlow = PreferredInspectorRow();
        }
    }

    private PacketFlowRow? PreferredInspectorRow() =>
        PacketFlows.FirstOrDefault(row =>
            (row.Flow.Kind is "HTTP" or "HTTPS")
            && (row.Flow.RequestBody.Length > 0 || row.Flow.ResponseBody.Length > 0))
        ?? PacketFlows.FirstOrDefault();

    private bool MatchesInspectorFilter(PacketFlow flow)
    {
        var key = _inspectorFilterKey;

        if (key != "all")
        {
            var matchesKey = key switch
            {
                "http" => flow.Kind is "HTTP" or "HTTPS",
                "https" => flow.Kind == "HTTPS",
                "dns" => flow.Kind == "DNS",
                "tls" => flow.Kind == "TLS",
                "quic" => flow.Kind == "QUIC",
                "tcp" => flow.Protocol == "TCP",
                "udp" => flow.Protocol == "UDP",
                _ => true
            };

            if (!matchesKey)
                return false;
        }

        if (_inspectorFilterText.Length == 0)
            return true;

        var text = _inspectorFilterText;
        return Contains(flow.Process, text)
               || Contains(flow.Host, text)
               || Contains(flow.Method, text)
               || Contains(flow.Path, text)
               || Contains(flow.Status, text)
               || Contains(flow.Local, text)
               || Contains(flow.Remote, text);
    }

    private static bool Contains(string value, string text) =>
        value.Contains(text, StringComparison.OrdinalIgnoreCase);

    private static PacketFlowRow ToPacketFlowRow(PacketFlow flow)
    {
        var target = flow.Host.Length > 0 ? flow.Host : flow.Remote;
        if (flow.Path.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || flow.Path.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            target = flow.Path;
        else if (flow.Path.Length > 0)
            target += flow.Path;

        var size = ByteFormatter.FormatBytes(flow.RequestBytes + flow.ResponseBytes);
        var duration = flow.DurationMs < 1000
            ? $"{flow.DurationMs} ms"
            : $"{flow.DurationMs / 1000.0:0.0} s";

        var requestSource = RequestFieldsSource(flow);
        var summary = FormFields.Summarize(requestSource, flow.ContentType);
        var payload = summary.Length > 0
            ? "SENT: " + summary
            : requestSource.Length > 0
                ? "SENT: " + PreviewText(requestSource, 140)
                : "—";

        return new PacketFlowRow(
            flow.Key,
            flow.LastSeen.ToLocalTime().ToString("HH:mm:ss"),
            flow.Process,
            flow.Kind,
            flow.Method,
            target,
            payload,
            PreviewResponse(flow.ResponseBody, flow.ContentType),
            flow.Status,
            size,
            duration,
            flow.Encrypted,
            $"{flow.Process} · {flow.Local} → {flow.Remote}\n{flow.Kind} · {flow.Host}\n{(flow.RequestBytes + flow.ResponseBytes)} bytes · {flow.Packets} packets\n{flow.Note}",
            flow);
    }

    /// <summary>POST/JSON body when present, otherwise GET query parameters.</summary>
    private static string RequestFieldsSource(PacketFlow flow)
    {
        if (flow.RequestBody.Length > 0)
            return flow.RequestBody;

        var query = flow.Path.IndexOf('?');
        return query >= 0 && query + 1 < flow.Path.Length
            ? flow.Path[(query + 1)..]
            : string.Empty;
    }

    private static string PreviewText(string text, int max)
    {
        var flat = Regex.Replace(text, @"\s+", " ").Trim();
        return flat.Length <= max ? flat : flat[..max] + "…";
    }

    private static string PreviewResponse(string body, string? contentType)
    {
        if (body.Length == 0)
            return "—";

        var trimmed = body.TrimStart();
        if (contentType?.Contains("html", StringComparison.OrdinalIgnoreCase) == true
            || trimmed.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("<html", StringComparison.OrdinalIgnoreCase))
        {
            var title = Regex.Match(
                body,
                @"<title[^>]*>(.*?)</title>",
                RegexOptions.IgnoreCase | RegexOptions.Singleline).Groups[1].Value;

            var text = Regex.Replace(body, @"<script[\s\S]*?</script>", " ", RegexOptions.IgnoreCase);
            text = Regex.Replace(text, @"<style[\s\S]*?</style>", " ", RegexOptions.IgnoreCase);
            text = Regex.Replace(text, "<[^>]+>", " ");
            text = WebUtility.HtmlDecode(text);
            text = Regex.Replace(text, @"\s+", " ").Trim();

            var heading = title.Length > 0
                ? "title: " + WebUtility.HtmlDecode(title.Trim())
                : "HTML";

            return text.Length > 0
                ? heading + " · " + PreviewText(text, 110)
                : heading;
        }

        return PreviewText(body, 160);
    }

    private static bool IsProxyHelperFlow(PacketFlow flow, int proxyPort)
    {
        var suffix = ":" + proxyPort.ToString(CultureInfo.InvariantCulture);
        if (flow.Local.EndsWith(suffix, StringComparison.Ordinal)
            || flow.Remote.EndsWith(suffix, StringComparison.Ordinal))
            return true;

        // The proxy's own outbound socket mirrors the proxied request in the packet capture.
        return flow.Process.Contains("DoorNet", StringComparison.OrdinalIgnoreCase);
    }

    private void SetInspectorFilter(object? parameter)
    {
        if (parameter is not string key || key.Length == 0)
            return;

        _inspectorFilterKey = key;
        RefreshInspectorRows();
    }

    private void UpdateInspectorDetail()
    {
        if (SelectedPacketFlow?.Flow is not { } flow)
        {
            InspectorFlowTitle = "Select a flow";
            InspectorFlowMeta = "The inspector shows DNS, TLS server names and plain HTTP headers/bodies. HTTPS payloads stay encrypted.";
            InspectorRequestHeaders = "—";
            InspectorRequestBody = "—";
            InspectorRequestFields = string.Empty;
            InspectorResponseHeaders = "—";
            InspectorResponseBody = "—";
            InspectorFlowNote = "No flow selected.";
            return;
        }

        InspectorFlowTitle = flow.Method.Length > 0
            ? $"{flow.Method} {flow.Host}{flow.Path}"
            : flow.Host.Length > 0
                ? $"{flow.Kind} · {flow.Host}"
                : $"{flow.Kind} · {flow.Remote}";

        InspectorFlowMeta = string.Join(
            " · ",
            new[]
            {
                flow.Process,
                $"{flow.Local} → {flow.Remote}",
                $"{flow.Packets} packets",
                ByteFormatter.FormatBytes(flow.RequestBytes + flow.ResponseBytes),
                $"{flow.DurationMs} ms",
                flow.ContentType
            }.Where(part => part.Length > 0));

        InspectorRequestHeaders = flow.RequestHeaders.Length == 0 ? "—" : flow.RequestHeaders;
        InspectorRequestBody = flow.RequestBody.Length == 0
            ? flow.Path.Contains('?') ? flow.Path : "—"
            : flow.RequestBody;
        InspectorRequestFields = FormFields.FormatForDisplay(RequestFieldsSource(flow), flow.ContentType);
        InspectorResponseHeaders = flow.ResponseHeaders.Length == 0 ? "—" : flow.ResponseHeaders;
        InspectorResponseBody = flow.ResponseBody.Length == 0 ? "—" : flow.ResponseBody;

        InspectorFlowNote = flow.Note.Length > 0
            ? flow.Note
            : flow.Encrypted
                ? "Encrypted traffic — payload is not readable from captured packets."
                : flow.Kind == "HTTP"
                    ? "Plain HTTP — headers and body were decoded from the packet stream."
                    : "No application payload was decoded for this flow.";
    }

    private void CopyInspectorDetail()
    {
        if (SelectedPacketFlow?.Flow is not { } flow)
            return;

        var sections = new List<string>
        {
            InspectorFlowTitle,
            InspectorFlowMeta,
            "REQUEST HEADERS\n" + InspectorRequestHeaders
        };

        if (HasInspectorRequestFields)
            sections.Add("SENT FIELDS\n" + InspectorRequestFields);

        sections.Add("REQUEST BODY\n" + InspectorRequestBody);
        sections.Add("RESPONSE HEADERS\n" + InspectorResponseHeaders);
        sections.Add("RESPONSE BODY\n" + InspectorResponseBody);
        sections.Add("NOTE\n" + InspectorFlowNote);

        var text = string.Join("\n\n", sections);

        try
        {
            Clipboard.SetText(text);
            InspectorStatusText = "Flow details copied to the clipboard.";
        }
        catch (Exception ex)
        {
            InspectorStatusText = $"Could not copy flow details: {ex.Message}";
        }
    }
}
