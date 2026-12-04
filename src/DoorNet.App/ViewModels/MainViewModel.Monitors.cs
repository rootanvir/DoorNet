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
    private bool _monitorsEnabled;
    private string _monitorStatusText = "Security monitors are off.";

    public ObservableCollection<MonitorAlertRow> MonitorAlerts { get; } = [];
    public RelayCommand ToggleMonitorsCommand { get; private set; } = null!;

    public bool MonitorsEnabled => _monitorsEnabled;
    public string MonitorToggleText => _monitorsEnabled ? "Security monitors: On" : "Security monitors: Off";
    public string MonitorStatusText { get => _monitorStatusText; private set => SetProperty(ref _monitorStatusText, value); }

    private void InitializeMonitors()
    {
        var settings = SettingsStore.Load();
        _monitorsEnabled = settings.SecurityMonitors;

        ToggleMonitorsCommand = new RelayCommand(ToggleMonitors);

        _monitors = new SecurityMonitors(OnMonitorEvent, OnMonitorStatus)
        {
            Enabled = _monitorsEnabled
        };

        if (_monitorsEnabled)
            _monitors.Start();
        else
            MonitorStatusText = "Security monitors are off.";
    }

    private void ToggleMonitors()
    {
        _monitorsEnabled = !_monitorsEnabled;

        var settings = SettingsStore.Load();
        settings.SecurityMonitors = _monitorsEnabled;
        SettingsStore.Save(settings);

        if (_monitors is null)
            return;

        _monitors.Enabled = _monitorsEnabled;
        if (_monitorsEnabled)
        {
            _monitors.Start();
            MonitorStatusText = _monitors.StatusText;
        }
        else
        {
            _monitors.Stop();
            MonitorStatusText = "Security monitors are off.";
        }

        OnPropertyChanged(nameof(MonitorsEnabled));
        OnPropertyChanged(nameof(MonitorToggleText));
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
