using System.IO;
using System.Text.Json;

namespace DoorNet.App.Platform;

public sealed class AppSettings
{
    public string Theme { get; set; } = "Dark";

    /// <summary>
    /// Relaunch through UAC on startup. Per-app byte usage (kernel ETW) and firewall rules
    /// need administrator rights; set to false to always start unprivileged.
    /// </summary>
    public bool AutoElevate { get; set; } = true;

    /// <summary>VirusTotal key entered in the app; empty falls back to .env / environment.</summary>
    public string VirusTotalApiKey { get; set; } = string.Empty;

    /// <summary>
    /// Leave the HTTPS interception certificate trusted after capture stops. This avoids a
    /// browser restart when capture is turned back on, at the cost of keeping the root installed.
    /// </summary>
    public bool KeepCertificateInstalled { get; set; }

    /// <summary>Website-blocker categories written to the hosts file; defaults to adult content.</summary>
    public List<string> BlockerCategories { get; set; } = ["porn"];

    /// <summary>Domains the website blocker must never write into the hosts file.</summary>
    public List<string> BlockerAllowedDomains { get; set; } = [];

    /// <summary>Raise an alert the first time an application opens an internet connection.</summary>
    public bool AppAccessAlerts { get; set; } = true;

    /// <summary>Executables the user allowed from an app-access alert; they stop raising one.</summary>
    public List<string> AllowedApps { get; set; } = [];

    /// <summary>Executables already reported once, so "first internet access" alerts never repeat.</summary>
    public List<string> SeenApps { get; set; } = [];

    /// <summary>Legacy all-on/all-off switch. Migrated into <see cref="MonitorFeatures"/>.</summary>
    public bool SecurityMonitors { get; set; } = true;

    /// <summary>Bitmask of enabled background security monitors; -1 means migrate from SecurityMonitors.</summary>
    public int MonitorFeatures { get; set; } = -1;
}

/// <summary>Small JSON store for UI preferences under %LocalAppData%\DoorNet.</summary>
public static class SettingsStore
{
    private static readonly string FolderPath =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DoorNet");

    private static readonly string FilePath = Path.Combine(FolderPath, "settings.json");

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static AppSettings Load()
    {
        try
        {
            if (!File.Exists(FilePath))
                return new AppSettings();

            return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new AppSettings();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return new AppSettings();
        }
    }

    public static void Save(AppSettings settings)
    {
        try
        {
            Directory.CreateDirectory(FolderPath);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(settings, Options));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>Stores (or clears, when empty) the VirusTotal key entered in the app.</summary>
    public static void SaveApiKey(string? key)
    {
        var settings = Load();
        settings.VirusTotalApiKey = key?.Trim() ?? string.Empty;
        Save(settings);
    }
}
