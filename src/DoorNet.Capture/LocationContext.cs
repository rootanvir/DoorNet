using System.Globalization;
using System.Net.Http;
using System.Text.Json;

namespace DoorNet.Capture;

/// <summary>Current conditions from Open-Meteo.</summary>
public sealed record WeatherInfo(
    double TemperatureC,
    double FeelsLikeC,
    double HumidityPercent,
    double PrecipitationMm,
    double WindKph,
    double WindDirection,
    string Condition,
    string Forecast);

/// <summary>Current air quality from Open-Meteo.</summary>
public sealed record AirQualityInfo(
    int UsAqi,
    double? Pm25,
    double? Pm10,
    double? Ozone,
    string Category);

/// <summary>Sun and moon facts for the fix.</summary>
public sealed record SunMoonInfo(
    string? Sunrise,
    string? Sunset,
    string DayLength,
    string MoonPhase,
    string MoonGlyph);

/// <summary>All free environmental context that can be derived from a coordinate.</summary>
public sealed record LocationContextResult(
    double? ElevationMeters,
    string? TimeZone,
    int? UtcOffsetSeconds,
    WeatherInfo? Weather,
    AirQualityInfo? AirQuality,
    SunMoonInfo SunMoon,
    string? Note);

/// <summary>
/// Open-Meteo fills in the free environmental context around a GPS fix: weather, air quality,
/// elevation, timezone and sunrise/sunset. Moon phase is calculated locally. No API key is
/// needed and every request is cached and user-triggered.
/// </summary>
public sealed class LocationContext
{
    private const string UserAgent = "DoorNet/0.1 (Windows; location context)";
    private static readonly HttpClient Http = CreateClient();
    private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(10);

    private readonly Dictionary<string, CacheEntry> _cache = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task<LocationContextResult> LookupAsync(
        double latitude,
        double longitude,
        CancellationToken cancellationToken = default)
    {
        var key = string.Create(
            CultureInfo.InvariantCulture,
            $"{Math.Round(latitude, 4):0.0000},{Math.Round(longitude, 4):0.0000}");

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_cache.TryGetValue(key, out var cached)
                && DateTime.UtcNow - cached.FetchedUtc < CacheTtl)
            {
                return cached.Result;
            }
        }
        finally
        {
            _gate.Release();
        }

        var weatherTask = TryWeatherAsync(latitude, longitude, cancellationToken);
        var airTask = TryAirAsync(latitude, longitude, cancellationToken);
        var elevationTask = TryElevationAsync(latitude, longitude, cancellationToken);
        await Task.WhenAll(weatherTask, airTask, elevationTask).ConfigureAwait(false);

        var weather = weatherTask.Result;
        var air = airTask.Result;
        var elevation = elevationTask.Result;
        var moon = MoonFor(DateTimeOffset.UtcNow);
        var offsetSeconds = weather?.UtcOffsetSeconds
            ?? (int)TimeZoneInfo.Local.GetUtcOffset(DateTimeOffset.Now).TotalSeconds;
        var sun = SunTimes(latitude, longitude, DateTimeOffset.UtcNow, offsetSeconds);

        var sunMoon = new SunMoonInfo(
            sun.Sunrise,
            sun.Sunset,
            sun.DayLength,
            moon.Name,
            moon.Glyph);

        var noteParts = new List<string>();
        if (weather is null)
            noteParts.Add("Weather unavailable.");
        if (air is null)
            noteParts.Add("Air quality unavailable.");
        if (elevation is null)
            noteParts.Add("Elevation unavailable.");

        var result = new LocationContextResult(
            elevation,
            weather?.TimeZone,
            weather?.UtcOffsetSeconds,
            weather?.Weather,
            air,
            sunMoon,
            noteParts.Count == 0 ? null : string.Join(" ", noteParts));

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _cache[key] = new CacheEntry(result, DateTime.UtcNow);
        }
        finally
        {
            _gate.Release();
        }

        return result;
    }

    private static async Task<WeatherResult?> TryWeatherAsync(
        double latitude,
        double longitude,
        CancellationToken cancellationToken)
    {
        var url = string.Create(
            CultureInfo.InvariantCulture,
            $"https://api.open-meteo.com/v1/forecast?latitude={latitude:0.000000}&longitude={longitude:0.000000}&current=temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,weather_code,wind_speed_10m,wind_direction_10m&daily=weather_code,temperature_2m_max,temperature_2m_min&timezone=auto&forecast_days=3");

        try
        {
            using var response = await Http.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return null;

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            var root = document.RootElement;
            if (!root.TryGetProperty("current", out var current))
                return null;

            var timeZone = root.TryGetProperty("timezone", out var timezoneElement)
                ? timezoneElement.GetString()
                : null;
            var utcOffset = root.TryGetProperty("utc_offset_seconds", out var offsetElement)
                && offsetElement.TryGetInt32(out var offset)
                ? offset
                : (int?)null;

            var weather = new WeatherInfo(
                ReadDouble(current, "temperature_2m") ?? 0,
                ReadDouble(current, "apparent_temperature") ?? 0,
                ReadDouble(current, "relative_humidity_2m") ?? 0,
                ReadDouble(current, "precipitation") ?? 0,
                ReadDouble(current, "wind_speed_10m") ?? 0,
                ReadDouble(current, "wind_direction_10m") ?? 0,
                DescribeWeather((int)(ReadDouble(current, "weather_code") ?? -1)),
                "—");

            if (root.TryGetProperty("daily", out var daily))
                weather = weather with { Forecast = BuildForecast(daily) };

            return new WeatherResult(weather, timeZone, utcOffset);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    private static async Task<AirQualityInfo?> TryAirAsync(
        double latitude,
        double longitude,
        CancellationToken cancellationToken)
    {
        var url = string.Create(
            CultureInfo.InvariantCulture,
            $"https://air-quality-api.open-meteo.com/v1/air-quality?latitude={latitude:0.000000}&longitude={longitude:0.000000}&current=us_aqi,pm2_5,pm10,ozone,nitrogen_dioxide&timezone=auto");

        try
        {
            using var response = await Http.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return null;

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            if (!document.RootElement.TryGetProperty("current", out var current))
                return null;

            var aqi = (int)(ReadDouble(current, "us_aqi") ?? -1);
            if (aqi < 0)
                return null;

            return new AirQualityInfo(
                aqi,
                ReadDouble(current, "pm2_5"),
                ReadDouble(current, "pm10"),
                ReadDouble(current, "ozone"),
                DescribeAqi(aqi));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    private static async Task<double?> TryElevationAsync(
        double latitude,
        double longitude,
        CancellationToken cancellationToken)
    {
        var url = string.Create(
            CultureInfo.InvariantCulture,
            $"https://api.open-meteo.com/v1/elevation?latitude={latitude:0.000000}&longitude={longitude:0.000000}");

        try
        {
            using var response = await Http.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return null;

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            if (!document.RootElement.TryGetProperty("elevation", out var elevation)
                || elevation.ValueKind != JsonValueKind.Array
                || elevation.GetArrayLength() == 0
                || !elevation[0].TryGetDouble(out var value))
            {
                return null;
            }

            return value;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    private static string BuildForecast(JsonElement daily)
    {
        if (!daily.TryGetProperty("time", out var times)
            || times.ValueKind != JsonValueKind.Array
            || !daily.TryGetProperty("temperature_2m_max", out var maximums)
            || !daily.TryGetProperty("temperature_2m_min", out var minimums))
        {
            return "—";
        }

        var parts = new List<string>();
        var count = Math.Min(3, times.GetArrayLength());

        for (var i = 0; i < count; i++)
        {
            if (times[i].GetString() is not { Length: > 0 } text
                || !DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out var day)
                || maximums[i].ValueKind != JsonValueKind.Number
                || minimums[i].ValueKind != JsonValueKind.Number
                || !maximums[i].TryGetDouble(out var high)
                || !minimums[i].TryGetDouble(out var low))
            {
                continue;
            }

            parts.Add($"{day:ddd} {high:0}/{low:0}°");
        }

        return parts.Count == 0 ? "—" : string.Join(" · ", parts);
    }

    /// <summary>
    /// NOAA sunrise/sunset calculation, done locally from the date and coordinates. The
    /// timezone offset only decides how the UTC result is displayed; no network is needed.
    /// </summary>
    private static (string? Sunrise, string? Sunset, string DayLength) SunTimes(
        double latitude,
        double longitude,
        DateTimeOffset now,
        int utcOffsetSeconds)
    {
        var date = now.UtcDateTime.Date;
        var julianDay = date.ToOADate() + 2415018.5;
        var t = (julianDay - 2451545.0) / 36525.0;

        var meanLongitude = Mod360(280.46646 + 36000.76983 * t + 0.0003032 * t * t);
        var meanAnomaly = Mod360(357.52911 + 35999.05029 * t - 0.0001537 * t * t);
        var eccentricity = 0.016708634 - 0.000042037 * t - 0.0000001267 * t * t;
        var anomalyRad = ToRadians(meanAnomaly);

        var equationOfCentre =
            Math.Sin(anomalyRad) * (1.914602 - 0.004817 * t - 0.000014 * t * t)
            + Math.Sin(2 * anomalyRad) * (0.019993 - 0.000101 * t)
            + Math.Sin(3 * anomalyRad) * 0.000289;

        var trueLongitude = meanLongitude + equationOfCentre;
        var omega = 125.04 - 1934.136 * t;
        var apparentLongitude = trueLongitude - 0.00569 - 0.00478 * Math.Sin(ToRadians(omega));
        var meanObliquity = 23 + (26 + (21.448 - 46.815 * t - 0.00059 * t * t + 0.001813 * t * t * t) / 60) / 60;
        var obliquity = meanObliquity + 0.00256 * Math.Cos(ToRadians(omega));
        var declination = Math.Asin(Math.Sin(ToRadians(obliquity)) * Math.Sin(ToRadians(apparentLongitude)));

        var y = Math.Tan(ToRadians(obliquity) / 2);
        y *= y;

        var equationOfTime = 4 * ToDegrees(
            y * Math.Sin(2 * ToRadians(meanLongitude))
            - 2 * eccentricity * Math.Sin(anomalyRad)
            + 4 * eccentricity * y * Math.Sin(anomalyRad) * Math.Cos(2 * ToRadians(meanLongitude))
            - 0.5 * y * y * Math.Sin(4 * ToRadians(meanLongitude))
            - 1.25 * eccentricity * eccentricity * Math.Sin(2 * anomalyRad));

        var solarNoonMinutes = 720 - (4 * longitude) - equationOfTime;
        var cosHourAngle = (Math.Cos(ToRadians(90.833))
                            - (Math.Sin(ToRadians(latitude)) * Math.Sin(declination)))
                           / (Math.Cos(ToRadians(latitude)) * Math.Cos(declination));

        if (cosHourAngle > 1)
            return (null, null, "0h 00m");

        if (cosHourAngle < -1)
            return (null, null, "24h 00m");

        var hourAngle = ToDegrees(Math.Acos(cosHourAngle));
        var offset = TimeSpan.FromSeconds(utcOffsetSeconds);

        var sunrise = date.AddMinutes(solarNoonMinutes - (4 * hourAngle)) + offset;
        var sunset = date.AddMinutes(solarNoonMinutes + (4 * hourAngle)) + offset;
        var dayLength = sunset - sunrise;

        if (dayLength < TimeSpan.Zero)
            dayLength += TimeSpan.FromDays(1);

        return (
            sunrise.ToString("HH:mm", CultureInfo.InvariantCulture),
            sunset.ToString("HH:mm", CultureInfo.InvariantCulture),
            $"{(int)dayLength.TotalHours}h {dayLength.Minutes:00}m");
    }

    private static double Mod360(double degrees)
    {
        var value = degrees % 360;
        return value < 0 ? value + 360 : value;
    }

    private static double ToRadians(double degrees) => degrees * Math.PI / 180;

    private static double ToDegrees(double radians) => radians * 180 / Math.PI;

    private static (string Name, string Glyph) MoonFor(DateTimeOffset now)
    {
        var knownNewMoon = new DateTimeOffset(2000, 1, 6, 18, 14, 0, TimeSpan.Zero);
        const double synodicMonth = 29.53058867;
        var days = (now - knownNewMoon).TotalDays % synodicMonth;
        var index = (int)Math.Round(days / synodicMonth * 8) % 8;

        return index switch
        {
            0 => ("New moon", "🌑"),
            1 => ("Waxing crescent", "🌒"),
            2 => ("First quarter", "🌓"),
            3 => ("Waxing gibbous", "🌔"),
            4 => ("Full moon", "🌕"),
            5 => ("Waning gibbous", "🌖"),
            6 => ("Last quarter", "🌗"),
            _ => ("Waning crescent", "🌘")
        };
    }

    private static string DescribeWeather(int code) => code switch
    {
        0 => "Clear sky",
        1 => "Mainly clear",
        2 => "Partly cloudy",
        3 => "Overcast",
        45 or 48 => "Fog",
        51 or 53 or 55 => "Drizzle",
        56 or 57 => "Freezing drizzle",
        61 or 63 or 65 => "Rain",
        66 or 67 => "Freezing rain",
        71 or 73 or 75 => "Snow",
        77 => "Snow grains",
        80 or 81 or 82 => "Rain showers",
        85 or 86 => "Snow showers",
        95 => "Thunderstorm",
        96 or 99 => "Thunderstorm with hail",
        _ => "Unknown"
    };

    private static string DescribeAqi(int aqi) => aqi switch
    {
        <= 50 => "Good",
        <= 100 => "Moderate",
        <= 150 => "Sensitive groups",
        <= 200 => "Unhealthy",
        <= 300 => "Very unhealthy",
        _ => "Hazardous"
    };

    private static double? ReadDouble(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.TryGetDouble(out var number)
            ? number
            : null;

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(12) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
        return client;
    }

    private sealed record WeatherResult(
        WeatherInfo Weather,
        string? TimeZone,
        int? UtcOffsetSeconds);

    private sealed record CacheEntry(LocationContextResult Result, DateTime FetchedUtc);
}
