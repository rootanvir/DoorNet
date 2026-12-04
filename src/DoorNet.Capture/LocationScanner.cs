using System.Runtime.InteropServices;
using Windows.Devices.Geolocation;

namespace DoorNet.Capture;

/// <summary>A coordinate fix from the Windows location service.</summary>
public sealed record LocationFix(
    double Latitude,
    double Longitude,
    double? AccuracyMeters,
    double? AltitudeMeters,
    double? AltitudeAccuracyMeters,
    double? SpeedMetersPerSecond,
    double? HeadingDegrees,
    string Source,
    DateTimeOffset Timestamp);

/// <summary>The fix, or why Windows could not produce one.</summary>
public sealed record LocationScanResult(
    LocationFix? Fix,
    string Status,
    string? Detail = null);

/// <summary>
/// Asks the Windows location service for a fix. Unpackaged desktop apps may be denied by
/// Windows privacy settings, and desktops often have no dedicated GPS receiver; the caller
/// is expected to fall back to city-level IP geolocation when this returns no fix.
/// </summary>
public sealed class LocationScanner
{
    /// <summary>Reports whether Windows location access is allowed.</summary>
    public static async Task<ScannerAvailability> GetAvailabilityAsync()
    {
        try
        {
            var access = await Geolocator.RequestAccessAsync().AsTask().ConfigureAwait(false);
            return access switch
            {
                GeolocationAccessStatus.Allowed => new ScannerAvailability("On", true, "Location allowed"),
                GeolocationAccessStatus.Denied => new ScannerAvailability("Off", false, "Location denied"),
                _ => new ScannerAvailability("Off", false, "Location unavailable")
            };
        }
        catch (Exception)
        {
            return new ScannerAvailability("Off", false, "Location unavailable");
        }
    }

    public async Task<LocationScanResult> TryGetAsync(
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var wait = timeout ?? TimeSpan.FromSeconds(6);

        try
        {
            var access = await Geolocator.RequestAccessAsync().AsTask(cancellationToken)
                .ConfigureAwait(false);

            if (access == GeolocationAccessStatus.Denied)
            {
                return new LocationScanResult(
                    null,
                    "Windows location access is denied.",
                    "Allow location in Windows Settings → Privacy → Location, then try again.");
            }

            if (access != GeolocationAccessStatus.Allowed)
            {
                return new LocationScanResult(
                    null,
                    "Windows did not grant location access.",
                    "The location service may be turned off or unavailable.");
            }

            var locator = new Geolocator
            {
                DesiredAccuracyInMeters = 50,
                ReportInterval = 0
            };

            var position = await locator.GetGeopositionAsync(
                    TimeSpan.FromSeconds(1),
                    wait)
                .AsTask(cancellationToken)
                .ConfigureAwait(false);

            var coordinate = position.Coordinate;
            var fix = new LocationFix(
                coordinate.Point.Position.Latitude,
                coordinate.Point.Position.Longitude,
                coordinate.Accuracy,
                coordinate.Point.Position.Altitude,
                coordinate.AltitudeAccuracy,
                coordinate.Speed,
                coordinate.Heading,
                DescribeSource(coordinate.PositionSource),
                coordinate.Timestamp);

            return new LocationScanResult(fix, "Windows location fix acquired.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException ex)
        {
            return new LocationScanResult(
                null,
                "No Windows location fix was available before the timeout.",
                ex.Message);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new LocationScanResult(
                null,
                "Windows location access is denied.",
                ex.Message);
        }
        catch (Exception ex) when (ex is COMException or TimeoutException or InvalidOperationException)
        {
            return new LocationScanResult(
                null,
                "No Windows location fix was available.",
                ex.Message);
        }
        catch (Exception ex)
        {
            return new LocationScanResult(
                null,
                "The Windows location service could not be reached.",
                ex.Message);
        }
    }

    private static string DescribeSource(PositionSource source) => source switch
    {
        PositionSource.Satellite => "GPS",
        PositionSource.WiFi => "Wi-Fi",
        PositionSource.Cellular => "Cellular",
        PositionSource.IPAddress => "IP address",
        _ => "Windows location"
    };
}
