using System.Diagnostics;
using System.Globalization;
using System.Net.Http;
using System.Text.Json;

namespace DoorNet.Capture;

/// <summary>One aircraft or other vehicle broadcasting ADS-B around the location.</summary>
public sealed record AircraftInfo(
    string Callsign,
    string Registration,
    string AircraftType,
    string Category,
    double Latitude,
    double Longitude,
    double? AltitudeFeet,
    double? SpeedKnots,
    double? Heading,
    string Squawk,
    double DistanceMeters,
    double BearingDegrees);

/// <summary>Aircraft seen around a coordinate, with the radius used for the search.</summary>
public sealed record AircraftScanResult(
    IReadOnlyList<AircraftInfo> Aircraft,
    double CenterLatitude,
    double CenterLongitude,
    double RadiusNauticalMiles,
    TimeSpan Duration,
    string? Note);

/// <summary>
/// Finds nearby aircraft from free ADS-B community data. adsb.lol's point API is primary;
/// OpenSky's anonymous state vector API is the fallback. Both expose aircraft that are
/// freely broadcasting position, altitude, speed and heading.
/// </summary>
public sealed class AircraftScanner
{
    private const string UserAgent = "DoorNet/0.1 (Windows; ADS-B nearby aircraft)";
    private static readonly HttpClient Http = CreateClient();

    public const double DefaultRadiusNm = 150;

    public async Task<AircraftScanResult> ScanAsync(
        double latitude,
        double longitude,
        double radiusNm = DefaultRadiusNm,
        CancellationToken cancellationToken = default)
    {
        if (double.IsNaN(latitude) || double.IsNaN(longitude))
            throw new InvalidOperationException("A GPS location is required before scanning for aircraft.");

        var stopwatch = Stopwatch.StartNew();
        var aircraft = await TryAdsbLolAsync(latitude, longitude, radiusNm, cancellationToken)
            .ConfigureAwait(false);

        aircraft ??= await TryOpenSkyAsync(latitude, longitude, radiusNm, cancellationToken)
            .ConfigureAwait(false);

        stopwatch.Stop();

        if (aircraft is null)
        {
            return new AircraftScanResult(
                [],
                latitude,
                longitude,
                radiusNm,
                stopwatch.Elapsed,
                "Aircraft data is unavailable right now. The free ADS-B services may be rate-limited.");
        }

        var ordered = aircraft
            .OrderBy(item => item.DistanceMeters)
            .Take(60)
            .ToArray();

        return new AircraftScanResult(
            ordered,
            latitude,
            longitude,
            radiusNm,
            stopwatch.Elapsed,
            ordered.Length == 0
                ? $"No ADS-B aircraft within {radiusNm:0} nautical miles."
                : null);
    }

    private static async Task<IReadOnlyList<AircraftInfo>?> TryAdsbLolAsync(
        double latitude,
        double longitude,
        double radiusNm,
        CancellationToken cancellationToken)
    {
        var url = string.Create(
            CultureInfo.InvariantCulture,
            $"https://api.adsb.lol/v2/point/{latitude:0.000000}/{longitude:0.000000}/{radiusNm:0}");

        try
        {
            using var response = await Http.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return null;

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            if (!document.RootElement.TryGetProperty("ac", out var array)
                || array.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var aircraft = new List<AircraftInfo>();

            foreach (var item in array.EnumerateArray())
            {
                var lat = ReadDouble(item, "lat");
                var lon = ReadDouble(item, "lon");
                if (lat is null || lon is null)
                    continue;

                var altitude = ReadDouble(item, "alt_baro") ?? ReadDouble(item, "alt_geom");
                var category = item.TryGetProperty("category", out var categoryElement)
                    ? categoryElement.GetString() ?? string.Empty
                    : string.Empty;

                var callsign = ReadString(item, "flight");
                var registration = ReadString(item, "r");
                var type = ReadString(item, "t");
                var squawk = ReadString(item, "squawk");

                aircraft.Add(new AircraftInfo(
                    callsign.Length > 0 ? callsign : registration.Length > 0 ? registration : ReadString(item, "hex"),
                    registration,
                    type,
                    DescribeCategory(category),
                    lat.Value,
                    lon.Value,
                    altitude,
                    ReadDouble(item, "gs"),
                    ReadDouble(item, "track"),
                    squawk,
                    DistanceMeters(latitude, longitude, lat.Value, lon.Value),
                    BearingDegrees(latitude, longitude, lat.Value, lon.Value)));
            }

            return aircraft;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    private static async Task<IReadOnlyList<AircraftInfo>?> TryOpenSkyAsync(
        double latitude,
        double longitude,
        double radiusNm,
        CancellationToken cancellationToken)
    {
        // 1 nautical mile is 1/60 degree of latitude; a little padding covers the longitude
        // compression at higher latitudes.
        var pad = radiusNm / 60.0;
        var latPad = pad;
        var lonPad = pad / Math.Max(0.2, Math.Cos(latitude * Math.PI / 180));
        var url = string.Create(
            CultureInfo.InvariantCulture,
            $"https://opensky-network.org/api/states/all?lamin={latitude - latPad:0.000000}&lomin={longitude - lonPad:0.000000}" +
            $"&lamax={latitude + latPad:0.000000}&lomax={longitude + lonPad:0.000000}");

        try
        {
            using var response = await Http.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return null;

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            if (!document.RootElement.TryGetProperty("states", out var states)
                || states.ValueKind != JsonValueKind.Array
                || states.ValueKind == JsonValueKind.Null)
            {
                return [];
            }

            var aircraft = new List<AircraftInfo>();

            foreach (var state in states.EnumerateArray())
            {
                if (state.ValueKind != JsonValueKind.Array || state.GetArrayLength() < 17)
                    continue;

                var lon = ReadArrayDouble(state, 5);
                var lat = ReadArrayDouble(state, 6);
                if (lat is null || lon is null)
                    continue;

                var icao = ReadArrayString(state, 0);
                var callsign = ReadArrayString(state, 1);
                double? altitude = ReadArrayDouble(state, 7) is { } meters ? meters * 3.28084 : null;
                double? speed = ReadArrayDouble(state, 9) is { } mps ? mps * 1.94384 : null;
                var heading = ReadArrayDouble(state, 10);

                aircraft.Add(new AircraftInfo(
                    callsign.Length > 0 ? callsign : icao,
                    icao,
                    string.Empty,
                    "Aircraft",
                    lat.Value,
                    lon.Value,
                    altitude,
                    speed,
                    heading,
                    ReadArrayString(state, 14),
                    DistanceMeters(latitude, longitude, lat.Value, lon.Value),
                    BearingDegrees(latitude, longitude, lat.Value, lon.Value)));
            }

            return aircraft;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    private static string DescribeCategory(string category) => category switch
    {
        "A1" => "Light plane",
        "A2" => "Small plane",
        "A3" => "Large plane",
        "A4" => "High-vortex plane",
        "A5" => "Heavy aircraft",
        "A6" => "High-performance aircraft",
        "A7" => "Helicopter",
        "B1" => "Glider",
        "B2" => "Balloon / airship",
        "B4" => "Drone",
        "B6" => "UAV",
        "C1" => "Ground vehicle",
        "C2" => "Ground vehicle",
        "C3" => "Obstacle",
        "C4" => "Ground vehicle",
        "C5" => "Ground vehicle",
        _ => "Aircraft"
    };

    private static string ReadString(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value))
            return string.Empty;

        return value.ValueKind == JsonValueKind.String
            ? value.GetString()?.Trim() ?? string.Empty
            : string.Empty;
    }

    private static double? ReadDouble(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value))
            return null;

        return value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out var number)
            ? number
            : null;
    }

    private static double? ReadArrayDouble(JsonElement array, int index) =>
        array[index].ValueKind == JsonValueKind.Number && array[index].TryGetDouble(out var value)
            ? value
            : null;

    private static string ReadArrayString(JsonElement array, int index) =>
        array[index].ValueKind == JsonValueKind.String
            ? array[index].GetString()?.Trim() ?? string.Empty
            : string.Empty;

    private static double DistanceMeters(double lat1, double lon1, double lat2, double lon2)
    {
        const double earthRadius = 6_371_000;
        var dLat = ToRadians(lat2 - lat1);
        var dLon = ToRadians(lon2 - lon1);
        var a = Math.Sin(dLat / 2) * Math.Sin(dLat / 2)
                + Math.Cos(ToRadians(lat1)) * Math.Cos(ToRadians(lat2))
                * Math.Sin(dLon / 2) * Math.Sin(dLon / 2);
        return earthRadius * 2 * Math.Atan2(Math.Sqrt(a), Math.Sqrt(1 - a));
    }

    private static double BearingDegrees(double lat1, double lon1, double lat2, double lon2)
    {
        var phi1 = ToRadians(lat1);
        var phi2 = ToRadians(lat2);
        var dLon = ToRadians(lon2 - lon1);
        var y = Math.Sin(dLon) * Math.Cos(phi2);
        var x = Math.Cos(phi1) * Math.Sin(phi2) - Math.Sin(phi1) * Math.Cos(phi2) * Math.Cos(dLon);
        return (Math.Atan2(y, x) * 180 / Math.PI + 360) % 360;
    }

    private static double ToRadians(double degrees) => degrees * Math.PI / 180;

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
        return client;
    }
}
