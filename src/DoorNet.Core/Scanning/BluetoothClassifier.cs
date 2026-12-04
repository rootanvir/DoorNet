using System.Globalization;

namespace DoorNet.Core.Scanning;

/// <summary>
/// Turns the sparse information in a Bluetooth LE advertisement into a vendor and a human
/// device type. Service UUIDs are the strongest signal; names fill the gaps for devices that
/// only advertise the generic access/profile services.
/// </summary>
public static class BluetoothClassifier
{
    private static readonly Dictionary<ushort, string> ServiceNames = new()
    {
        [0x1800] = "Generic Access",
        [0x1801] = "Generic Attribute",
        [0x1804] = "Tx Power",
        [0x1805] = "Current Time",
        [0x1808] = "Glucose",
        [0x1809] = "Health Thermometer",
        [0x180A] = "Device Information",
        [0x180D] = "Heart Rate",
        [0x180F] = "Battery",
        [0x1810] = "Blood Pressure",
        [0x1811] = "Alert Notification",
        [0x1812] = "Human Interface Device",
        [0x1814] = "Running Speed",
        [0x1816] = "Cycling Speed",
        [0x1818] = "Cycling Power",
        [0x181A] = "Environmental Sensing",
        [0x181C] = "User Data",
        [0x181D] = "Weight Scale",
        [0x1822] = "Pulse Oximeter",
        [0x1826] = "Fitness Machine",
        [0x1108] = "Headset",
        [0x110A] = "Audio Source",
        [0x110B] = "Audio Sink",
        [0x111E] = "Handsfree",
        [0xFE9F] = "Google Fast Pair",
        [0xFEAA] = "Eddystone",
        [0xFD6F] = "Exposure Notification"
    };

    private static readonly Dictionary<ushort, string> CompanyNames = new()
    {
        [0x0001] = "Nokia",
        [0x0002] = "Intel",
        [0x0003] = "IBM",
        [0x0004] = "Toshiba",
        [0x0006] = "Microsoft",
        [0x000D] = "Texas Instruments",
        [0x000F] = "Broadcom",
        [0x004C] = "Apple",
        [0x0059] = "Nordic Semiconductor",
        [0x0075] = "Samsung",
        [0x00E0] = "Google"
    };

    /// <summary>Maps a 16-bit Bluetooth SIG company identifier to a vendor name.</summary>
    public static string VendorFromCompanyId(ushort companyId) =>
        CompanyNames.TryGetValue(companyId, out var name) ? name : string.Empty;

    /// <summary>Friendly names for the advertised GATT service UUIDs.</summary>
    public static IReadOnlyList<string> DescribeServices(IReadOnlyCollection<Guid> serviceUuids)
    {
        var names = new List<string>();

        foreach (var uuid in serviceUuids)
        {
            var id = ShortId(uuid);
            if (id is null)
                continue;

            var name = ServiceNames.TryGetValue(id.Value, out var known)
                ? known
                : $"0x{id.Value:X4}";

            if (!names.Contains(name, StringComparer.OrdinalIgnoreCase))
                names.Add(name);
        }

        return names;
    }

    /// <summary>
    /// Best-effort category from GATT services and the advertised name. This is deliberately
    /// conservative: unknown advertisements fall back to "BLE device" rather than guessing.
    /// </summary>
    public static string Classify(
        string? name,
        IReadOnlyCollection<Guid> serviceUuids,
        bool connectable,
        ushort? appearance = null)
    {
        var text = (name ?? string.Empty).Trim().ToLowerInvariant();
        var services = serviceUuids
            .Select(ShortId)
            .Where(id => id.HasValue)
            .Select(id => id!.Value)
            .ToHashSet();

        // The GATT appearance is the most direct category a device can advertise.
        if (appearance is { } appearanceValue
            && AppearanceCategory(appearanceValue) is { } appearanceType)
        {
            return appearanceType;
        }

        // Strong service signals next.
        if (services.Contains(0x1812))
            return "Keyboard / mouse";

        if (services.Overlaps([0x1108, 0x110A, 0x110B, 0x111E]))
            return "Headphones / speaker";

        if (services.Overlaps([0x180D, 0x1814, 0x1816, 0x1818, 0x1826]))
            return "Fitness sensor";

        if (services.Overlaps([0x1808, 0x1809, 0x1810, 0x181D, 0x1822]))
            return "Health sensor";

        if (services.Overlaps([0xFEAA, 0xFD6F]))
            return "Beacon";

        // Names are useful for audio accessories and phones that only expose generic services.
        if (ContainsAny(text, "airpod", "buds", "earbud", "headphone", "headset", "speaker",
                "soundcore", "jbl", "bose", "beats", "sonos", "sennheiser", "audio", "wh-", "wf-"))
        {
            return "Headphones / speaker";
        }

        if (ContainsAny(text, "watch", "band", "fitbit", "garmin", "amazfit", "wearable",
                "tracker", "smart tag", "tile"))
        {
            return "Watch / tracker";
        }

        if (ContainsAny(text, "keyboard", "mouse", "trackpad", "mx master", "mx keys"))
            return "Keyboard / mouse";

        if (ContainsAny(text, "iphone", "phone", "galaxy", "pixel", "oneplus", "redmi",
                "xiaomi", "huawei", "oppo", "vivo", "realme", "android"))
        {
            return "Phone";
        }

        if (ContainsAny(text, "ipad", "tablet"))
            return "Tablet";

        if (ContainsAny(text, "tv", "roku", "chromecast", "fire tv", "android tv"))
            return "TV / media";

        if (text.Contains("printer", StringComparison.Ordinal))
            return "Printer";

        if (ContainsAny(text, "car", "vehicle", "tesla", "bmw", "audi", "toyota"))
            return "Vehicle";

        if (ContainsAny(text, "beacon", "eddystone", "ibeacon"))
            return "Beacon";

        if (ContainsAny(text, "sensor", "thermo", "hygro", "air quality", "temp"))
            return "Sensor";

        if (services.Contains(0x1811))
            return "Watch / tracker";

        if (services.Overlaps([0x180F, 0x180A]) && !connectable)
            return "Beacon / sensor";

        if (!connectable)
            return "Beacon / sensor";

        return "BLE device";
    }

    /// <summary>Extracts the 16-bit alias from the Bluetooth base UUID, when it has one.</summary>
    public static ushort? ShortId(Guid uuid)
    {
        var text = uuid.ToString("D", CultureInfo.InvariantCulture);
        if (text.Length == 36
            && text[8..] == "-0000-1000-8000-00805f9b34fb"
            && text.StartsWith("0000", StringComparison.OrdinalIgnoreCase)
            && ushort.TryParse(text.AsSpan(4, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var id))
        {
            return id;
        }

        return null;
    }

    /// <summary>Maps the GATT appearance category to a human device type.</summary>
    public static string? AppearanceCategory(ushort appearance) =>
        (appearance & 0xFFC0) switch
        {
            0x0040 => "Phone",
            0x0080 => "Computer",
            0x00C0 => "Watch / tracker",
            0x0100 or 0x0140 => "Display / clock",
            0x0180 => "Remote control",
            0x01C0 => "Wearable",
            0x0200 or 0x0240 => "Tracker",
            0x0280 => "Media player",
            0x02C0 => "Barcode scanner",
            0x0300 => "Health sensor",
            0x0340 => "Fitness sensor",
            0x0380 => "Health sensor",
            0x03C0 => "Keyboard / mouse",
            0x0400 => "Health sensor",
            0x0440 or 0x0480 => "Fitness sensor",
            0x04C0 => "Control device",
            0x0500 => "Network device",
            0x0540 or 0x0980 => "Sensor",
            0x0580 or 0x07C0 => "Light",
            0x05C0 or 0x0600 or 0x0640 or 0x0680 or 0x06C0 or 0x0800 or 0x0900 => "Home appliance",
            0x0700 => "Access control",
            0x0740 => "Motorized device",
            0x0780 => "Power device",
            0x0840 => "Headphones / speaker",
            0x0880 => "Audio source",
            0x08C0 => "Vehicle",
            0x0940 => "Wearable",
            _ => null
        };

    private static bool ContainsAny(string text, params string[] needles) =>
        needles.Any(needle => text.Contains(needle, StringComparison.Ordinal));
}
