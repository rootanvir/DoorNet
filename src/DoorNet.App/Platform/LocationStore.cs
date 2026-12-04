using System.IO;
using System.Text.Json;

namespace DoorNet.App.Platform;

/// <summary>A place the user saved from the GPS panel.</summary>
public sealed class SavedPlace
{
    public string Name { get; set; } = string.Empty;

    public double Latitude { get; set; }

    public double Longitude { get; set; }

    public DateTimeOffset SavedAt { get; set; } = DateTimeOffset.Now;
}

/// <summary>The local JSON book for saved places and the geofence.</summary>
public sealed class LocationBook
{
    public List<SavedPlace> Places { get; set; } = [];

    public bool GeofenceEnabled { get; set; }

    public double GeofenceLatitude { get; set; }

    public double GeofenceLongitude { get; set; }

    public double GeofenceRadiusMeters { get; set; } = 500;
}

/// <summary>Small JSON store for GPS places and geofence state.</summary>
public static class LocationStore
{
    private static readonly string FolderPath =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DoorNet");

    private static readonly string FilePath = Path.Combine(FolderPath, "location.json");

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static LocationBook Load()
    {
        try
        {
            if (!File.Exists(FilePath))
                return new LocationBook();

            return JsonSerializer.Deserialize<LocationBook>(File.ReadAllText(FilePath)) ?? new LocationBook();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return new LocationBook();
        }
    }

    public static void Save(LocationBook book)
    {
        try
        {
            Directory.CreateDirectory(FolderPath);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(book, Options));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
