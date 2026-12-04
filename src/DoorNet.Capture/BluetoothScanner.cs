using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using DoorNet.Core.Scanning;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Radios;
using Windows.Storage.Streams;

namespace DoorNet.Capture;

/// <summary>A Bluetooth LE advertiser seen during a scan.</summary>
public sealed record BleDevice(
    string Address,
    string AddressType,
    string Name,
    string Vendor,
    string DeviceType,
    short Rssi,
    bool Connectable,
    string AdvertisementType,
    IReadOnlyList<string> Services,
    DateTimeOffset LastSeen);

/// <summary>Progress while the Bluetooth radio is listening for advertisements.</summary>
public sealed record BluetoothScanProgress(TimeSpan Elapsed, TimeSpan Duration, int Devices);

/// <summary>Devices seen during one listening window, plus a reason when the radio could not help.</summary>
public sealed record BluetoothScanResult(
    IReadOnlyList<BleDevice> Devices,
    TimeSpan Duration,
    string? Note);

/// <summary>
/// Listens for Bluetooth LE advertisements through the Windows Runtime watcher. This finds
/// nearby phones, watches, sensors, headphones and beacons that are advertising; classic-only
/// devices do not broadcast BLE advertisements and are therefore not part of this list.
/// </summary>
public sealed class BluetoothScanner
{
    public static readonly TimeSpan DefaultDuration = TimeSpan.FromSeconds(8);

    public async Task<BluetoothScanResult> ScanAsync(
        TimeSpan? duration = null,
        IProgress<BluetoothScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var window = duration ?? DefaultDuration;
        if (window <= TimeSpan.Zero)
            window = DefaultDuration;

        var radioNote = await CheckRadioAsync().ConfigureAwait(false);
        if (radioNote is not null)
            return new BluetoothScanResult([], TimeSpan.Zero, radioNote);

        var stopwatch = Stopwatch.StartNew();
        var devices = new ConcurrentDictionary<ulong, DeviceEntry>();
        var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var watcher = new BluetoothLEAdvertisementWatcher
        {
            ScanningMode = BluetoothLEScanningMode.Active
        };

        void OnReceived(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
        {
            var name = args.Advertisement.LocalName?.Trim() ?? string.Empty;
            var services = args.Advertisement.ServiceUuids?.ToArray() ?? [];
            var companyIds = args.Advertisement.ManufacturerData?
                .Select(data => data.CompanyId)
                .Distinct()
                .ToArray() ?? [];
            var randomized = args.BluetoothAddressType == BluetoothAddressType.Random;
            var appearance = ReadAppearance(args.Advertisement);

            var entry = new DeviceEntry(
                name,
                args.RawSignalStrengthInDBm,
                args.IsConnectable,
                args.AdvertisementType,
                services,
                companyIds,
                appearance,
                randomized,
                DateTimeOffset.Now);

            devices.AddOrUpdate(
                args.BluetoothAddress,
                entry,
                (_, existing) => entry with
                {
                    Name = name.Length > 0 ? name : existing.Name,
                    Services = services.Length > 0 ? services : existing.Services,
                    CompanyIds = companyIds.Length > 0 ? companyIds : existing.CompanyIds,
                    Appearance = appearance ?? existing.Appearance
                });
        }

        void OnStopped(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementWatcherStoppedEventArgs args) =>
            stopped.TrySetResult();

        watcher.Received += OnReceived;
        watcher.Stopped += OnStopped;

        string? note = null;

        try
        {
            watcher.Start();

            if (watcher.Status == BluetoothLEAdvertisementWatcherStatus.Aborted)
            {
                note = "Bluetooth scanning could not start. Check that the radio is enabled and not in airplane mode.";
            }
            else
            {
                var lastReport = TimeSpan.Zero;

                while (stopwatch.Elapsed < window)
                {
                    var remaining = window - stopwatch.Elapsed;
                    await Task.Delay(
                            remaining < TimeSpan.FromMilliseconds(500)
                                ? remaining
                                : TimeSpan.FromMilliseconds(500),
                            cancellationToken)
                        .ConfigureAwait(false);

                    if (stopwatch.Elapsed - lastReport >= TimeSpan.FromSeconds(1))
                    {
                        lastReport = stopwatch.Elapsed;
                        progress?.Report(new BluetoothScanProgress(stopwatch.Elapsed, window, devices.Count));
                    }
                }
            }
        }
        finally
        {
            watcher.Received -= OnReceived;
            watcher.Stopped -= OnStopped;

            if (watcher.Status == BluetoothLEAdvertisementWatcherStatus.Started)
                watcher.Stop();

            await Task.WhenAny(stopped.Task, Task.Delay(TimeSpan.FromSeconds(1), CancellationToken.None))
                .ConfigureAwait(false);
        }

        stopwatch.Stop();

        var results = devices
            .Select(pair =>
            {
                var address = FormatAddress(pair.Key);
                var entry = pair.Value;

                var vendor = entry.Randomized
                    ? string.Empty
                    : OuiVendors.Lookup(address) ?? string.Empty;

                if (vendor.Length == 0)
                {
                    foreach (var companyId in entry.CompanyIds)
                    {
                        var company = BluetoothClassifier.VendorFromCompanyId(companyId);
                        if (company.Length > 0)
                        {
                            vendor = company;
                            break;
                        }
                    }
                }

                if (vendor.Length == 0)
                    vendor = entry.Randomized ? "Randomized address" : "Unknown vendor";

                var serviceNames = BluetoothClassifier.DescribeServices(entry.Services);
                var deviceType = BluetoothClassifier.Classify(
                    entry.Name,
                    entry.Services,
                    entry.Connectable,
                    entry.Appearance);

                return new BleDevice(
                    address,
                    entry.Randomized ? "Random" : "Public",
                    entry.Name.Length == 0 ? "(unnamed)" : entry.Name,
                    vendor,
                    deviceType,
                    entry.Rssi,
                    entry.Connectable,
                    DescribeAdvertisement(entry.Type),
                    serviceNames,
                    entry.LastSeen);
            })
            .OrderByDescending(device => device.Rssi)
            .ThenBy(device => device.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (results.Length == 0 && note is null)
            note = "No Bluetooth LE advertisements were seen. Classic-only devices do not appear here.";

        return new BluetoothScanResult(results, stopwatch.Elapsed, note);
    }

    /// <summary>Formats a 48-bit BLE address as six colon-separated hex bytes.</summary>
    public static string FormatAddress(ulong address)
    {
        var bytes = new byte[6];
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] = (byte)((address >> (8 * (5 - i))) & 0xFF);

        return string.Join(":", bytes.Select(value => value.ToString("X2", CultureInfo.InvariantCulture)));
    }

    /// <summary>Reports whether a Bluetooth radio exists and is switched on.</summary>
    public static async Task<ScannerAvailability> GetAvailabilityAsync()
    {
        try
        {
            var radios = await Radio.GetRadiosAsync().AsTask().ConfigureAwait(false);
            var radio = radios.FirstOrDefault(item => item.Kind == RadioKind.Bluetooth);

            if (radio is null)
                return new ScannerAvailability("Off", false, "No Bluetooth radio");

            return radio.State == RadioState.On
                ? new ScannerAvailability("On", true, "Radio on")
                : new ScannerAvailability("Off", false, "Radio off");
        }
        catch (Exception)
        {
            return new ScannerAvailability("Off", false, "Bluetooth unavailable");
        }
    }

    private static string DescribeAdvertisement(BluetoothLEAdvertisementType type) => type switch
    {
        BluetoothLEAdvertisementType.ConnectableUndirected => "Connectable",
        BluetoothLEAdvertisementType.ConnectableDirected => "Directed",
        BluetoothLEAdvertisementType.ScannableUndirected => "Scannable",
        BluetoothLEAdvertisementType.NonConnectableUndirected => "Beacon",
        BluetoothLEAdvertisementType.ScanResponse => "Scan response",
        _ => "Unknown"
    };

    private static ushort? ReadAppearance(BluetoothLEAdvertisement advertisement)
    {
        var sections = advertisement.DataSections;
        if (sections is null)
            return null;

        foreach (var section in sections)
        {
            if (section.DataType != BluetoothLEAdvertisementDataTypes.Appearance
                || section.Data is not { Length: >= 2 } data)
            {
                continue;
            }

            try
            {
                using var reader = DataReader.FromBuffer(data);
                return reader.ReadUInt16();
            }
            catch (Exception)
            {
                return null;
            }
        }

        return null;
    }

    private static async Task<string?> CheckRadioAsync()
    {
        try
        {
            var radios = await Radio.GetRadiosAsync().AsTask().ConfigureAwait(false);
            var bluetooth = radios.FirstOrDefault(radio => radio.Kind == RadioKind.Bluetooth);

            if (bluetooth is null)
                return "No Bluetooth radio was found on this machine.";

            if (bluetooth.State != RadioState.On)
                return "Bluetooth is turned off.";
        }
        catch (Exception)
        {
            // Radio enumeration is best-effort; the watcher itself reports failures.
        }

        return null;
    }

    private sealed record DeviceEntry(
        string Name,
        short Rssi,
        bool Connectable,
        BluetoothLEAdvertisementType Type,
        Guid[] Services,
        ushort[] CompanyIds,
        ushort? Appearance,
        bool Randomized,
        DateTimeOffset LastSeen);
}
