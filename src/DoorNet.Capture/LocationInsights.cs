using System.Globalization;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace DoorNet.Capture;

/// <summary>A named place near the current location, enriched from OpenStreetMap.</summary>
public sealed record NearbyPlace(
    string Name,
    string Category,
    string Group,
    double Latitude,
    double Longitude,
    double DistanceMeters,
    double BearingDegrees);

/// <summary>Reverse-geocoded address and nearby amenities for one coordinate.</summary>
public sealed record LocationInsightsResult(
    string? Address,
    IReadOnlyList<NearbyPlace> Places,
    string? Note);

/// <summary>
/// Free location context from OpenStreetMap services: Nominatim for the street address and
/// Overpass for nearby amenities. Both are optional; a failure in one does not hide the other.
/// Requests are cached briefly and only sent when the user asks for a fix.
/// </summary>
public sealed class LocationInsights
{
    private const string NominatimEndpoint = "https://nominatim.openstreetmap.org/reverse";
    private const string UserAgent = "DoorNet/0.1 (Windows; location panel)";

    private static readonly string[] OverpassEndpoints =
    [
        "https://overpass-api.de/api/interpreter",
        "https://overpass.kumi.systems/api/interpreter"
    ];

    private static readonly string[] PhotonTags =
    [
        "amenity:restaurant", "amenity:cafe", "amenity:fast_food", "amenity:food_court",
        "amenity:bar", "amenity:pub", "amenity:fuel", "amenity:charging_station",
        "amenity:hospital", "amenity:clinic", "amenity:pharmacy", "amenity:dentist",
        "amenity:bank", "amenity:atm", "amenity:post_office", "amenity:school",
        "amenity:university", "amenity:police", "amenity:fire_station", "amenity:parking",
        "amenity:bus_station", "amenity:place_of_worship", "amenity:marketplace",
        "shop:supermarket", "shop:convenience", "shop:mall", "shop:department_store",
        "shop:bakery", "shop:butcher", "shop:greengrocer", "shop:electronics",
        "shop:clothes", "shop:hardware", "shop:books",
        "tourism:hotel", "tourism:hostel", "tourism:guest_house", "tourism:attraction",
        "tourism:museum", "tourism:viewpoint", "tourism:artwork",
        "leisure:park", "leisure:garden", "leisure:fitness_centre", "leisure:playground",
        "leisure:sports_centre", "leisure:pitch", "leisure:swimming_pool",
        "railway:station", "railway:halt", "railway:tram_stop",
        "highway:bus_stop",
        "aeroway:aerodrome", "aeroway:terminal",
        "healthcare:hospital", "healthcare:clinic", "healthcare:pharmacy",
        "healthcare:doctor", "healthcare:dentist"
    ];

    private static readonly string PhotonTagQuery = string.Join(
        "&",
        PhotonTags.Select(tag => "osm_tag=" + Uri.EscapeDataString(tag)));

    private static readonly HttpClient Http = CreateClient();

    private readonly Dictionary<string, CacheEntry> _cache = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task<LocationInsightsResult> LookupAsync(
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
                && DateTime.UtcNow - cached.FetchedUtc < TimeSpan.FromMinutes(10))
            {
                return cached.Result;
            }
        }
        finally
        {
            _gate.Release();
        }

        var addressTask = TryAddressAsync(latitude, longitude, cancellationToken);
        var placesTask = TryPlacesAsync(latitude, longitude, cancellationToken);
        await Task.WhenAll(addressTask, placesTask).ConfigureAwait(false);

        var result = new LocationInsightsResult(
            addressTask.Result.Address,
            placesTask.Result.Places,
            CombineNotes(addressTask.Result.Note, placesTask.Result.Note));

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

    private static async Task<(string? Address, string? Note)> TryAddressAsync(
        double latitude,
        double longitude,
        CancellationToken cancellationToken)
    {
        var url = string.Create(
            CultureInfo.InvariantCulture,
            $"{NominatimEndpoint}?format=jsonv2&lat={latitude:0.000000}&lon={longitude:0.000000}&zoom=18&addressdetails=1");

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Accept.ParseAdd("application/json");

            using var response = await Http.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return (null, "Address lookup was unavailable.");

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            if (!document.RootElement.TryGetProperty("display_name", out var display)
                || display.GetString() is not { Length: > 0 } text)
            {
                return (null, "No address was returned for this point.");
            }

            return (text, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return (null, "Address lookup failed.");
        }
    }

    private static async Task<(IReadOnlyList<NearbyPlace> Places, string? Note)> TryPlacesAsync(
        double latitude,
        double longitude,
        CancellationToken cancellationToken)
    {
        // Photon's reverse endpoint accepts many osm_tag filters in one request, so it gives
        // the complete nearby list without the rate limits of per-category geocoding.
        var photon = await TryPhotonAsync(latitude, longitude, cancellationToken).ConfigureAwait(false);
        if (photon is not null)
            return (photon, photon.Count == 0 ? "No named places within 2 km." : null);

        // Overpass is a fallback for when the Photon demo server is unavailable.
        var query = BuildOverpassQuery(latitude, longitude);

        foreach (var endpoint in OverpassEndpoints)
        {
            try
            {
                using var content = new StringContent(
                    "data=" + Uri.EscapeDataString(query),
                    Encoding.UTF8,
                    "application/x-www-form-urlencoded");

                using var response = await Http.PostAsync(endpoint, content, cancellationToken)
                    .ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                    continue;

                await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken)
                    .ConfigureAwait(false);
                using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);

                return (ParsePlaces(document.RootElement, latitude, longitude), null);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
            {
                // Try the next Overpass instance.
            }
        }

        return ([], "Nearby places are unavailable right now.");
    }

    private static async Task<IReadOnlyList<NearbyPlace>?> TryPhotonAsync(
        double latitude,
        double longitude,
        CancellationToken cancellationToken)
    {
        var url = string.Create(
            CultureInfo.InvariantCulture,
            $"https://photon.komoot.io/reverse?lon={longitude:0.000000}&lat={latitude:0.000000}&radius=2&limit=50&{PhotonTagQuery}");

        try
        {
            using var response = await Http.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return null;

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            return ParsePhotonPlaces(document.RootElement, latitude, longitude);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    private static IReadOnlyList<NearbyPlace> ParsePhotonPlaces(
        JsonElement root,
        double centerLatitude,
        double centerLongitude)
    {
        if (!root.TryGetProperty("features", out var features)
            || features.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var places = new List<NearbyPlace>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var feature in features.EnumerateArray())
        {
            if (!feature.TryGetProperty("properties", out var properties)
                || !properties.TryGetProperty("name", out var nameElement)
                || nameElement.GetString() is not { Length: > 0 } name
                || !properties.TryGetProperty("osm_key", out var keyElement)
                || keyElement.GetString() is not { Length: > 0 } key
                || !properties.TryGetProperty("osm_value", out var valueElement)
                || valueElement.GetString() is not { Length: > 0 } value)
            {
                continue;
            }

            if (!feature.TryGetProperty("geometry", out var geometry)
                || !geometry.TryGetProperty("coordinates", out var coordinates)
                || coordinates.ValueKind != JsonValueKind.Array
                || coordinates.GetArrayLength() < 2)
            {
                continue;
            }

            var longitude = coordinates[0].GetDouble();
            var latitude = coordinates[1].GetDouble();
            var distance = DistanceMeters(centerLatitude, centerLongitude, latitude, longitude);

            if (distance > 2200)
                continue;

            var (category, group) = Describe(key, value);
            var bearing = BearingDegrees(centerLatitude, centerLongitude, latitude, longitude);

            var dedupeKey = $"{name}|{latitude:0.00000}|{longitude:0.00000}";
            if (!seen.Add(dedupeKey))
                continue;

            places.Add(new NearbyPlace(
                name.Trim(),
                category,
                group,
                latitude,
                longitude,
                distance,
                bearing));
        }

        return places
            .OrderBy(place => place.DistanceMeters)
            .Take(40)
            .ToArray();
    }

    private static string BuildOverpassQuery(double latitude, double longitude) => string.Create(
        CultureInfo.InvariantCulture,
        $$"""
        [out:json][timeout:12];
        (
          nwr(around:2000,{{latitude:0.000000}},{{longitude:0.000000}})[amenity~"^(restaurant|cafe|fast_food|food_court|bar|pub|fuel|charging_station|hospital|clinic|pharmacy|dentist|bank|atm|post_office|school|university|police|fire_station|parking|bus_station|place_of_worship|marketplace)$"];
          nwr(around:2000,{{latitude:0.000000}},{{longitude:0.000000}})[shop~"^(supermarket|convenience|mall|department_store|bakery|butcher|greengrocer|electronics|clothes|hardware|books)$"];
          nwr(around:2000,{{latitude:0.000000}},{{longitude:0.000000}})[tourism~"^(hotel|hostel|guest_house|attraction|museum|viewpoint|artwork)$"];
          nwr(around:2000,{{latitude:0.000000}},{{longitude:0.000000}})[leisure~"^(park|garden|fitness_centre|playground|sports_centre|pitch|swimming_pool)$"];
          nwr(around:2000,{{latitude:0.000000}},{{longitude:0.000000}})[railway~"^(station|halt|tram_stop)$"];
          nwr(around:2000,{{latitude:0.000000}},{{longitude:0.000000}})[highway="bus_stop"];
          nwr(around:2000,{{latitude:0.000000}},{{longitude:0.000000}})[aeroway~"^(aerodrome|terminal)$"];
          nwr(around:2000,{{latitude:0.000000}},{{longitude:0.000000}})[healthcare~"^(hospital|clinic|pharmacy|doctor|dentist)$"];
        );
        out center 80;
        """);

    private static IReadOnlyList<NearbyPlace> ParsePlaces(
        JsonElement root,
        double centerLatitude,
        double centerLongitude)
    {
        if (!root.TryGetProperty("elements", out var elements)
            || elements.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var places = new List<NearbyPlace>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var element in elements.EnumerateArray())
        {
            if (!element.TryGetProperty("tags", out var tags)
                || !tags.TryGetProperty("name", out var nameElement)
                || nameElement.GetString() is not { Length: > 0 } name)
            {
                continue;
            }

            var latitude = ReadDouble(element, "lat")
                ?? ReadNestedDouble(element, "center", "lat");
            var longitude = ReadDouble(element, "lon")
                ?? ReadNestedDouble(element, "center", "lon");

            if (latitude is null || longitude is null)
                continue;

            var (category, group) = Describe(tags);
            var distance = DistanceMeters(centerLatitude, centerLongitude, latitude.Value, longitude.Value);
            var bearing = BearingDegrees(centerLatitude, centerLongitude, latitude.Value, longitude.Value);

            var key = $"{name}|{latitude.Value:0.00000}|{longitude.Value:0.00000}";
            if (!seen.Add(key))
                continue;

            places.Add(new NearbyPlace(
                name.Trim(),
                category,
                group,
                latitude.Value,
                longitude.Value,
                distance,
                bearing));
        }

        return places
            .OrderBy(place => place.DistanceMeters)
            .Take(40)
            .ToArray();
    }

    private static (string Category, string Group) Describe(JsonElement tags)
    {
        if (TryTag(tags, "amenity", out var value))
            return Describe("amenity", value);

        if (TryTag(tags, "shop", out value))
            return Describe("shop", value);

        if (TryTag(tags, "tourism", out value))
            return Describe("tourism", value);

        if (TryTag(tags, "leisure", out value))
            return Describe("leisure", value);

        if (TryTag(tags, "railway", out value))
            return Describe("railway", value);

        if (TryTag(tags, "highway", out value))
            return Describe("highway", value);

        if (TryTag(tags, "aeroway", out value))
            return Describe("aeroway", value);

        if (TryTag(tags, "healthcare", out value))
            return Describe("healthcare", value);

        return ("Place", "Other");
    }

    private static (string Category, string Group) Describe(string key, string value) => key switch
    {
        "amenity" => value switch
        {
            "restaurant" => ("Restaurant", "Food"),
            "cafe" => ("Cafe", "Food"),
            "fast_food" => ("Fast food", "Food"),
            "food_court" => ("Food court", "Food"),
            "bar" or "pub" => ("Bar", "Food"),
            "fuel" => ("Fuel", "Transport"),
            "charging_station" => ("EV charging", "Transport"),
            "hospital" => ("Hospital", "Health"),
            "clinic" => ("Clinic", "Health"),
            "pharmacy" => ("Pharmacy", "Health"),
            "dentist" => ("Dentist", "Health"),
            "bank" => ("Bank", "Services"),
            "atm" => ("ATM", "Services"),
            "post_office" => ("Post office", "Services"),
            "school" => ("School", "Services"),
            "university" => ("University", "Services"),
            "police" => ("Police", "Services"),
            "fire_station" => ("Fire station", "Services"),
            "parking" => ("Parking", "Transport"),
            "bus_station" => ("Bus station", "Transport"),
            "place_of_worship" => ("Place of worship", "Services"),
            "marketplace" => ("Market", "Shopping"),
            _ => (TitleCase(value), "Other")
        },
        "shop" => value switch
        {
            "supermarket" => ("Supermarket", "Shopping"),
            "convenience" => ("Convenience store", "Shopping"),
            "mall" or "department_store" => ("Shopping mall", "Shopping"),
            "bakery" => ("Bakery", "Food"),
            "butcher" => ("Butcher", "Food"),
            "greengrocer" => ("Greengrocer", "Food"),
            "electronics" => ("Electronics", "Shopping"),
            "clothes" => ("Clothes", "Shopping"),
            "hardware" => ("Hardware", "Shopping"),
            "books" => ("Books", "Shopping"),
            _ => (TitleCase(value), "Shopping")
        },
        "tourism" => value switch
        {
            "hotel" => ("Hotel", "Travel"),
            "hostel" => ("Hostel", "Travel"),
            "guest_house" => ("Guest house", "Travel"),
            "attraction" => ("Attraction", "Leisure"),
            "museum" => ("Museum", "Leisure"),
            "viewpoint" => ("Viewpoint", "Leisure"),
            "artwork" => ("Artwork", "Leisure"),
            _ => (TitleCase(value), "Leisure")
        },
        "leisure" => value switch
        {
            "park" => ("Park", "Leisure"),
            "garden" => ("Garden", "Leisure"),
            "fitness_centre" => ("Gym", "Leisure"),
            "playground" => ("Playground", "Leisure"),
            "sports_centre" => ("Sports centre", "Leisure"),
            "pitch" => ("Sports pitch", "Leisure"),
            "swimming_pool" => ("Swimming pool", "Leisure"),
            _ => (TitleCase(value), "Leisure")
        },
        "railway" => (value is "tram_stop" ? "Tram stop" : "Station", "Transport"),
        "highway" => ("Bus stop", "Transport"),
        "aeroway" => (value == "terminal" ? "Airport terminal" : "Airport", "Transport"),
        "healthcare" => (TitleCase(value), "Health"),
        _ => ("Place", "Other")
    };

    private static bool TryTag(JsonElement tags, string name, out string value)
    {
        if (tags.TryGetProperty(name, out var element)
            && element.GetString() is { Length: > 0 } text)
        {
            value = text;
            return true;
        }

        value = string.Empty;
        return false;
    }

    private static string TitleCase(string value)
    {
        var words = value.Replace('_', ' ').Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return string.Join(" ", words.Select(word =>
            word.Length == 0
                ? word
                : char.ToUpperInvariant(word[0]) + word[1..]));
    }

    private static double? ReadDouble(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.TryGetDouble(out var number)
            ? number
            : null;

    private static double? ReadNestedDouble(JsonElement element, string parent, string name) =>
        element.TryGetProperty(parent, out var nested) ? ReadDouble(nested, name) : null;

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

    private static string? CombineNotes(string? first, string? second)
    {
        var parts = new[] { first, second }.Where(part => !string.IsNullOrWhiteSpace(part)).ToArray();
        return parts.Length == 0 ? null : string.Join(" ", parts);
    }

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
        return client;
    }

    private sealed record CacheEntry(LocationInsightsResult Result, DateTime FetchedUtc);
}
