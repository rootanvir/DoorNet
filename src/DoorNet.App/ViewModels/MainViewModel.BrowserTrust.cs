using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Windows.Input;
using DoorNet.App.Platform;
using DoorNet.Capture;
using Microsoft.Win32;

namespace DoorNet.App.ViewModels;

/// <summary>
/// Settings-side control of the HTTPS interception certificate and browser trust: manual
/// install/remove, Firefox-family configuration, and permission/readiness status.
/// </summary>
public sealed partial class MainViewModel
{
    private CertificateTrustInfo _certificateTrust = new(false, false, null, null, InterceptionCertificate.PfxPath);
    private bool _keepCertificateInstalled;
    private string _browserTrustStatus = string.Empty;
    private string _trustActionText = string.Empty;
    private string _npcapStatus = string.Empty;
    private string _virusTotalScanStatus = string.Empty;

    public RelayCommand InstallCertificateCommand { get; private set; } = null!;
    public RelayCommand RemoveCertificateCommand { get; private set; } = null!;
    public RelayCommand ConfigureBrowserTrustCommand { get; private set; } = null!;
    public RelayCommand RefreshBrowserTrustCommand { get; private set; } = null!;
    public RelayCommand ToggleKeepCertificateCommand { get; private set; } = null!;
    public RelayCommand OpenCertificateManagerCommand { get; private set; } = null!;
    public RelayCommand ScanFileCommand { get; private set; } = null!;

    public bool KeepCertificateInstalled => _keepCertificateInstalled;
    public string KeepCertificateButtonText => _keepCertificateInstalled
        ? "Keep certificate after stop: On"
        : "Keep certificate after stop: Off";

    public string CertificateTrustStatus => _certificateTrust.Trusted
        ? "Trusted in your user certificate store"
        : _certificateTrust.Exists
            ? "Created, but Windows does not trust it"
            : "Not installed";

    public string CertificateTrustDetail
    {
        get
        {
            if (!_certificateTrust.Exists)
                return "No interception certificate yet. Install it here, or start HTTPS capture.";

            var expires = _certificateTrust.ExpiresAt is { } date
                ? date.ToString("dd MMM yyyy")
                : "unknown";

            return $"Thumbprint {_certificateTrust.Thumbprint} · expires {expires} · {_certificateTrust.PfxPath}";
        }
    }

    public string BrowserTrustStatusText => _browserTrustStatus;
    public string BrowserTrustNote =>
        "Chrome, Edge, Brave, Opera and Vivaldi use the Windows certificate store automatically. " +
        "Firefox, LibreWolf, Waterfox, Zen, Floorp and Mullvad Browser get security.enterprise_roots.enabled. " +
        "Tor Browser and apps with certificate pinning cannot be intercepted.";
    public string TrustActionText => _trustActionText;
    public bool HasTrustActionText => _trustActionText.Length > 0;
    public string VirusTotalScanStatus => _virusTotalScanStatus;
    public bool HasVirusTotalScanStatus => _virusTotalScanStatus.Length > 0;

    public bool IsElevated => Environment.IsPrivilegedProcess;
    public bool IsCertificateInstalled => _certificateTrust.Exists;
    public bool IsCertificateTrusted => _certificateTrust.Trusted;
    public bool IsNpcapInstalled =>
        !_npcapStatus.StartsWith("Not found", StringComparison.OrdinalIgnoreCase);
    public string ElevationStatusText => IsElevated
        ? "Administrator — packet capture and firewall changes are available"
        : "Standard user — packet capture needs Restart elevated";
    public string NpcapStatusText => _npcapStatus;
    public string ProxyStatusText => IsHttpsProxyRunning
        ? $"On · 127.0.0.1:{_httpsProxy.Port}"
        : "Off";

    private void InitializeBrowserTrust()
    {
        var settings = SettingsStore.Load();
        _keepCertificateInstalled = settings.KeepCertificateInstalled;
        HttpsProxySource.KeepCertificateOnStop = _keepCertificateInstalled;
        _npcapStatus = ReadNpcapStatus();

        InstallCertificateCommand = new RelayCommand(InstallCertificate, () => !IsHttpsProxyRunning);
        RemoveCertificateCommand = new RelayCommand(RemoveCertificate, () => !IsHttpsProxyRunning);
        ConfigureBrowserTrustCommand = new RelayCommand(ConfigureBrowserTrust);
        RefreshBrowserTrustCommand = new RelayCommand(RefreshTrustStatuses);
        ToggleKeepCertificateCommand = new RelayCommand(ToggleKeepCertificate);
        OpenCertificateManagerCommand = new RelayCommand(OpenCertificateManager);
        ScanFileCommand = new RelayCommand(() => _ = ScanFileWithVirusTotalAsync());

        RefreshTrustStatuses();
    }

    /// <summary>Re-reads certificate and browser state after start/stop/install/remove.</summary>
    private void RefreshTrustStatuses()
    {
        _certificateTrust = InterceptionCertificate.GetInfo();
        _browserTrustStatus = FirefoxTrust.DescribeBrowsers();

        OnPropertyChanged(nameof(CertificateTrustStatus));
        OnPropertyChanged(nameof(CertificateTrustDetail));
        OnPropertyChanged(nameof(BrowserTrustStatusText));
        OnPropertyChanged(nameof(TrustActionText));
        OnPropertyChanged(nameof(HasTrustActionText));
        OnPropertyChanged(nameof(ProxyStatusText));
        OnPropertyChanged(nameof(NpcapStatusText));
        OnPropertyChanged(nameof(IsElevated));
        OnPropertyChanged(nameof(IsCertificateInstalled));
        OnPropertyChanged(nameof(IsCertificateTrusted));
        OnPropertyChanged(nameof(IsNpcapInstalled));
        OnPropertyChanged(nameof(ElevationStatusText));
        CommandManager.InvalidateRequerySuggested();
    }

    private void SetTrustAction(string text)
    {
        _trustActionText = text;
        OnPropertyChanged(nameof(TrustActionText));
        OnPropertyChanged(nameof(HasTrustActionText));
    }

    private void InstallCertificate()
    {
        try
        {
            var info = InterceptionCertificate.Install();
            SetTrustAction(info.Trusted
                ? "Certificate installed in your user store. Chrome, Edge, Brave, Opera and Vivaldi can use it immediately."
                : "The certificate was created, but Windows did not confirm trust.");
        }
        catch (Exception ex)
        {
            SetTrustAction($"Certificate install failed: {ex.Message}");
        }

        RefreshTrustStatuses();
    }

    private void RemoveCertificate()
    {
        if (IsHttpsProxyRunning)
        {
            SetTrustAction("Stop HTTPS capture before removing the certificate.");
            return;
        }

        try
        {
            var info = InterceptionCertificate.Remove();
            SetTrustAction(info.Trusted
                ? "Windows still reports the certificate as trusted. Try Remove again or use the certificate manager."
                : "Certificate removed from your user store.");
        }
        catch (Exception ex)
        {
            SetTrustAction($"Certificate removal failed: {ex.Message}");
        }

        RefreshTrustStatuses();
    }

    private void ConfigureBrowserTrust()
    {
        try
        {
            if (!_certificateTrust.Trusted)
                InterceptionCertificate.Install();

            var result = FirefoxTrust.Configure();
            SetTrustAction(result.Summary);
        }
        catch (Exception ex)
        {
            SetTrustAction($"Browser trust could not be configured: {ex.Message}");
        }

        RefreshTrustStatuses();
    }

    private void ToggleKeepCertificate()
    {
        _keepCertificateInstalled = !_keepCertificateInstalled;

        var settings = SettingsStore.Load();
        settings.KeepCertificateInstalled = _keepCertificateInstalled;
        SettingsStore.Save(settings);
        HttpsProxySource.KeepCertificateOnStop = _keepCertificateInstalled;

        if (_keepCertificateInstalled)
        {
            if (IsHttpsProxyRunning)
            {
                SetTrustAction("Certificate will stay installed when HTTPS capture stops.");
            }
            else
            {
                var info = InterceptionCertificate.Install();
                SetTrustAction(info.Trusted
                    ? "Certificate installed. It will stay trusted after HTTPS capture stops."
                    : "Certificate created, but Windows did not confirm trust.");
            }
        }
        else if (!IsHttpsProxyRunning)
        {
            var info = InterceptionCertificate.Remove();
            SetTrustAction(info.Trusted
                ? "Windows still reports the certificate as trusted. Try Remove certificate again."
                : "Certificate removed because it is no longer kept after capture stops.");
        }
        else
        {
            SetTrustAction("The certificate will be removed when HTTPS capture stops.");
        }

        OnPropertyChanged(nameof(KeepCertificateInstalled));
        OnPropertyChanged(nameof(KeepCertificateButtonText));
        RefreshTrustStatuses();
    }

    private async Task ScanFileWithVirusTotalAsync()
    {
        if (!_reputation.IsAvailable)
        {
            SetVirusTotalScanStatus("Add a VirusTotal key first.");
            return;
        }

        var dialog = new OpenFileDialog
        {
            Title = "Scan a file with VirusTotal",
            CheckFileExists = true,
            Multiselect = false,
            Filter = "All files (*.*)|*.*"
        };

        if (dialog.ShowDialog() != true)
            return;

        SetVirusTotalScanStatus("Hashing the file…");

        try
        {
            var hash = await Task.Run(() =>
            {
                using var stream = File.OpenRead(dialog.FileName);
                return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
            }).ConfigureAwait(true);

            SetVirusTotalScanStatus("Checking VirusTotal…");
            var reputation = await _reputation.LookupAsync(hash).ConfigureAwait(true);

            SetVirusTotalScanStatus(reputation switch
            {
                null => $"No report for {Path.GetFileName(dialog.FileName)}.",
                { Total: 0 } => $"No reports yet for {Path.GetFileName(dialog.FileName)}.",
                { Malicious: > 0 } => $"{Path.GetFileName(dialog.FileName)}: {reputation.Summary} · {reputation.Detail}",
                _ => $"{Path.GetFileName(dialog.FileName)}: clean · 0/{reputation.Total}"
            });
        }
        catch (Exception ex)
        {
            SetVirusTotalScanStatus($"Scan failed: {ex.Message}");
        }
    }

    private void SetVirusTotalScanStatus(string text)
    {
        _virusTotalScanStatus = text;
        OnPropertyChanged(nameof(VirusTotalScanStatus));
        OnPropertyChanged(nameof(HasVirusTotalScanStatus));
    }

    private void OpenCertificateManager()
    {
        try
        {
            Process.Start(new ProcessStartInfo("certmgr.msc") { UseShellExecute = true });
            SetTrustAction("Opened the Windows certificate manager. DoorNet's root is under Trusted Root Certification Authorities.");
        }
        catch (Exception ex)
        {
            SetTrustAction($"Could not open the certificate manager: {ex.Message}");
        }
    }

    private static string ReadNpcapStatus()
    {
        foreach (var path in new[] { @"SOFTWARE\Npcap", @"SOFTWARE\WOW6432Node\Npcap" })
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(path);
                if (key?.GetValue("Version") is string version && version.Length > 0)
                    return $"Installed · version {version}";
            }
            catch (Exception)
            {
            }
        }

        var system = Environment.SystemDirectory;
        if (File.Exists(Path.Combine(system, "Npcap", "wpcap.dll")))
            return "Installed";
        if (File.Exists(Path.Combine(system, "wpcap.dll")))
            return "Installed (legacy WinPcap)";

        return "Not found — Start capture will fail until Npcap is installed";
    }
}
