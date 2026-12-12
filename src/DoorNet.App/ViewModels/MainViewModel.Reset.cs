using System.Windows;
using DoorNet.App.Platform;
using DoorNet.Capture;

namespace DoorNet.App.ViewModels;

/// <summary>
/// One-click undo for every system-level change DoorNet makes. This is deliberately broader
/// than "turn everything off": it removes the firewall rules, the hosts-file blocklist, the
/// saved system-proxy settings, the interception certificate and the Firefox trust entry, so
/// a machine can be returned to its pre-DoorNet network state without uninstalling the app.
/// </summary>
public sealed partial class MainViewModel
{
    private bool _isResetting;
    private string _resetStatusText = string.Empty;

    public RelayCommand ResetDoorNetChangesCommand { get; private set; } = null!;

    public bool IsResetting
    {
        get => _isResetting;
        private set
        {
            if (!SetProperty(ref _isResetting, value))
                return;

            OnPropertyChanged(nameof(ResetButtonText));
            OnPropertyChanged(nameof(ResetButtonEnabled));
        }
    }

    public bool ResetButtonEnabled => !IsResetting;
    public string ResetButtonText => IsResetting ? "Resetting…" : "Reset everything";

    public string ResetStatusText
    {
        get => _resetStatusText;
        private set
        {
            if (SetProperty(ref _resetStatusText, value))
                OnPropertyChanged(nameof(HasResetStatus));
        }
    }

    public bool HasResetStatus => _resetStatusText.Length > 0;

    private void InitializeReset()
    {
        ResetDoorNetChangesCommand = new RelayCommand(() => _ = ResetDoorNetChangesAsync());
    }

    private async Task ResetDoorNetChangesAsync()
    {
        if (IsResetting)
            return;

        // Firewall rules, the hosts file and machine certificates need elevation. Refuse a
        // half-reset rather than leaving the user unsure about which changes are still active.
        if (!Environment.IsPrivilegedProcess)
        {
            var elevate = MessageBox.Show(
                "Resetting DoorNet needs administrator rights to remove firewall rules, the hosts-file blocklist and machine-wide certificates.\n\n" +
                "Restart DoorNet elevated now? After it restarts, click Reset everything again.",
                "Reset DoorNet changes",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (elevate == MessageBoxResult.Yes)
                RestartElevated();

            return;
        }

        var confirm = MessageBox.Show(
            "This removes every change DoorNet made to this PC:\n\n" +
            "  • DoorNet firewall rules for blocked applications\n" +
            "  • The website-blocker section in the Windows hosts file\n" +
            "  • System proxy settings saved by HTTPS capture\n" +
            "  • The DoorNet interception certificate and browser trust entries\n\n" +
            "DoorNet settings, saved places and cached blocklists are kept. Continue?",
            "Reset DoorNet changes",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes)
            return;

        IsResetting = true;
        ResetStatusText = "Stopping capture and HTTPS proxy…";
        var results = new List<string>();

        try
        {
            if (IsInspectorRunning)
                StopInspector();

            if (IsHttpsProxyRunning)
            {
                _httpsProxy.Stop(removeCertificate: false);
                OnProxyStateChanged();
                results.Add("HTTPS capture stopped and its system proxy restored.");
            }

            // Restores settings left behind by a crashed session even when the proxy is not
            // running in this process.
            results.Add(await Task.Run(HttpsProxySource.ResetSystemProxy).ConfigureAwait(true));

            results.Add(_firewall.ResetAll().Message);

            var hosts = await Task.Run(WebsiteBlocker.ResetHosts).ConfigureAwait(true);
            results.Add(hosts.Message);

            results.Add(await Task.Run(InterceptionCertificate.Reset).ConfigureAwait(true));

            var firefoxProfiles = await Task.Run(FirefoxTrust.RemoveConfiguration).ConfigureAwait(true);
            results.Add(firefoxProfiles > 0
                ? $"Removed the Firefox trust preference from {firefoxProfiles} profile(s)."
                : "No Firefox-family trust preference needed removing.");

            _keepCertificateInstalled = false;
            var settings = SettingsStore.Load();
            settings.KeepCertificateInstalled = false;
            SettingsStore.Save(settings);
            HttpsProxySource.KeepCertificateOnStop = false;

            _blockedAttempts.Clear();
            BlockedSiteAlerts.Clear();
            RebuildAlertEvents();

            ApplyWebsiteBlockerStatus(WebsiteBlocker.GetStatus());

            OnPropertyChanged(nameof(IsFirewallEnabled));
            OnPropertyChanged(nameof(FirewallStateText));
            OnPropertyChanged(nameof(FirewallTooltip));
            OnPropertyChanged(nameof(KeepCertificateInstalled));
            OnPropertyChanged(nameof(KeepCertificateButtonText));
            RefreshTrustStatuses();
            _ = TickAsync();

            ResetStatusText = string.Join(Environment.NewLine, results);
        }
        catch (Exception ex)
        {
            ResetStatusText = $"Reset failed: {ex.Message}";
        }
        finally
        {
            IsResetting = false;
        }
    }
}
