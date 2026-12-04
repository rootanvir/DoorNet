using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Media;
using System.Windows;
using System.Windows.Media;
using DoorNet.App.Platform;
using DoorNet.Capture;
using DoorNet.Core.Scanning;

namespace DoorNet.App.ViewModels;

/// <summary>
/// The free GPS toolkit: environment, saved places, geofence, map actions,
/// nearby ADS-B aircraft and Wi-Fi/Bluetooth/GPS availability.
/// </summary>
public sealed partial class MainViewModel
{
    private static readonly Brush AvailableBrush = FrozenBrush("#35E08E");
    private static readonly Brush UnavailableBrush = FrozenBrush("#F27983");
    private static readonly Brush NeutralBrush = FrozenBrush("#5A6C7E");
    private static readonly Brush WarningBrush = FrozenBrush("#F5B95C");

    private readonly LocationContext _locationContext = new();
    private readonly AircraftScanner _aircraftScanner = new();

    private LocationBook _locationBook = new();
    private CancellationTokenSource? _aircraftCts;

    private string _wifiAvailabilityText = "—";
    private Brush _wifiAvailabilityBrush = NeutralBrush;
    private string _bluetoothAvailabilityText = "—";
    private Brush _bluetoothAvailabilityBrush = NeutralBrush;
    private string _gpsAvailabilityText = "—";
    private Brush _gpsAvailabilityBrush = NeutralBrush;

    private string _weatherText = "—";
    private string _weatherDetailText = "—";
    private string _weatherForecastText = "—";
    private string _airQualityText = "—";
    private string _airQualityDetailText = "—";
    private string _elevationText = "—";
    private string _timezoneText = "—";
    private string _sunriseText = "—";
    private string _sunsetText = "—";
    private string _dayLengthText = "—";
    private string _moonText = "—";
    private string _environmentStatusText = "Find a location to load weather, air quality, elevation and sun/moon data.";
    private string _locationActionStatusText = string.Empty;

    private double _headingDegrees = double.NaN;
    private double _speedMetersPerSecond = double.NaN;

    private string _savedPlaceNameInput = string.Empty;
    private string _savedPlacesStatusText = "No saved places yet.";

    private bool _hasGeofence;
    private bool? _lastGeofenceInside;
    private double _geofenceLatitude;
    private double _geofenceLongitude;
    private double _geofenceRadiusMeters = 500;
    private string _geofenceRadiusText = "500";
    private string _geofenceStatusText = "No geofence set.";
    private Brush _geofenceBrush = NeutralBrush;

    private bool _isAircraftScanning;
    private string _aircraftStatusText = "Find a GPS location in the GPS tab, then scan for nearby aircraft.";
    private string _aircraftSummaryText = string.Empty;
    private string _aircraftEmptyTitle = "No aircraft scan yet";
    private string _aircraftEmptyText = "Find a GPS location in the GPS tab, then scan for nearby aircraft.";
    private IReadOnlyList<NearbyPlace> _aircraftMapPlaces = [];

    public ObservableCollection<SavedPlaceRow> SavedPlaces { get; } = [];
    public ObservableCollection<GeofenceAlertRow> GeofenceAlerts { get; } = [];
    public ObservableCollection<AircraftRow> Aircraft { get; } = [];

    public RelayCommand SavePlaceCommand { get; private set; } = null!;
    public RelayCommand<object?> RemoveSavedPlaceCommand { get; private set; } = null!;
    public RelayCommand<object?> OpenSavedPlaceCommand { get; private set; } = null!;
    public RelayCommand<object?> OpenDirectionsCommand { get; private set; } = null!;
    public RelayCommand CopyCoordinatesCommand { get; private set; } = null!;
    public RelayCommand OpenGoogleMapsCommand { get; private set; } = null!;
    public RelayCommand OpenOpenStreetMapCommand { get; private set; } = null!;
    public RelayCommand SetGeofenceCommand { get; private set; } = null!;
    public RelayCommand ClearGeofenceCommand { get; private set; } = null!;
    public RelayCommand ScanAircraftCommand { get; private set; } = null!;
    public RelayCommand RefreshScannerStatusCommand { get; private set; } = null!;

    public string WifiAvailabilityText { get => _wifiAvailabilityText; private set => SetProperty(ref _wifiAvailabilityText, value); }
    public Brush WifiAvailabilityBrush { get => _wifiAvailabilityBrush; private set => SetProperty(ref _wifiAvailabilityBrush, value); }
    public string BluetoothAvailabilityText { get => _bluetoothAvailabilityText; private set => SetProperty(ref _bluetoothAvailabilityText, value); }
    public Brush BluetoothAvailabilityBrush { get => _bluetoothAvailabilityBrush; private set => SetProperty(ref _bluetoothAvailabilityBrush, value); }
    public string GpsAvailabilityText { get => _gpsAvailabilityText; private set => SetProperty(ref _gpsAvailabilityText, value); }
    public Brush GpsAvailabilityBrush { get => _gpsAvailabilityBrush; private set => SetProperty(ref _gpsAvailabilityBrush, value); }

    public string WeatherText { get => _weatherText; private set => SetProperty(ref _weatherText, value); }
    public string WeatherDetailText { get => _weatherDetailText; private set => SetProperty(ref _weatherDetailText, value); }
    public string WeatherForecastText { get => _weatherForecastText; private set => SetProperty(ref _weatherForecastText, value); }
    public string AirQualityText { get => _airQualityText; private set => SetProperty(ref _airQualityText, value); }
    public string AirQualityDetailText { get => _airQualityDetailText; private set => SetProperty(ref _airQualityDetailText, value); }
    public string ElevationText { get => _elevationText; private set => SetProperty(ref _elevationText, value); }
    public string TimezoneText { get => _timezoneText; private set => SetProperty(ref _timezoneText, value); }
    public string SunriseText { get => _sunriseText; private set => SetProperty(ref _sunriseText, value); }
    public string SunsetText { get => _sunsetText; private set => SetProperty(ref _sunsetText, value); }
    public string DayLengthText { get => _dayLengthText; private set => SetProperty(ref _dayLengthText, value); }
    public string MoonText { get => _moonText; private set => SetProperty(ref _moonText, value); }
    public string EnvironmentStatusText { get => _environmentStatusText; private set => SetProperty(ref _environmentStatusText, value); }
    public string LocationActionStatusText { get => _locationActionStatusText; private set => SetProperty(ref _locationActionStatusText, value); }

    public double HeadingDegrees { get => _headingDegrees; private set => SetProperty(ref _headingDegrees, value); }
    public double SpeedMetersPerSecond { get => _speedMetersPerSecond; private set => SetProperty(ref _speedMetersPerSecond, value); }

    public string SavedPlaceNameInput { get => _savedPlaceNameInput; set => SetProperty(ref _savedPlaceNameInput, value); }
    public string SavedPlacesStatusText { get => _savedPlacesStatusText; private set => SetProperty(ref _savedPlacesStatusText, value); }

    public bool HasGeofence { get => _hasGeofence; private set => SetProperty(ref _hasGeofence, value); }
    public string GeofenceRadiusText { get => _geofenceRadiusText; set => SetProperty(ref _geofenceRadiusText, value); }
    public string GeofenceStatusText { get => _geofenceStatusText; private set => SetProperty(ref _geofenceStatusText, value); }
    public Brush GeofenceBrush { get => _geofenceBrush; private set => SetProperty(ref _geofenceBrush, value); }

    public bool IsAircraftScanning
    {
        get => _isAircraftScanning;
        private set
        {
            if (!SetProperty(ref _isAircraftScanning, value))
                return;

            OnPropertyChanged(nameof(AircraftButtonText));
            OnPropertyChanged(nameof(AircraftButtonEnabled));
            OnPropertyChanged(nameof(ShowAircraftEmpty));
        }
    }

    public string AircraftButtonText => IsAircraftScanning ? "Scanning…" : "Scan aircraft";
    public bool AircraftButtonEnabled => !IsAircraftScanning;
    public string AircraftStatusText { get => _aircraftStatusText; private set => SetProperty(ref _aircraftStatusText, value); }
    public string AircraftSummaryText { get => _aircraftSummaryText; private set => SetProperty(ref _aircraftSummaryText, value); }
    public string AircraftEmptyTitle { get => _aircraftEmptyTitle; private set => SetProperty(ref _aircraftEmptyTitle, value); }
    public string AircraftEmptyText { get => _aircraftEmptyText; private set => SetProperty(ref _aircraftEmptyText, value); }
    public IReadOnlyList<NearbyPlace> AircraftMapPlaces { get => _aircraftMapPlaces; private set => SetProperty(ref _aircraftMapPlaces, value); }
    public bool HasAircraftResults => Aircraft.Count > 0;
    public bool ShowAircraftEmpty => !HasAircraftResults;

    private void InitializeLocationTools()
    {
        SavePlaceCommand = new RelayCommand(SaveCurrentPlace);
        RemoveSavedPlaceCommand = new RelayCommand<object?>(RemoveSavedPlace);
        OpenSavedPlaceCommand = new RelayCommand<object?>(OpenSavedPlace);
        OpenDirectionsCommand = new RelayCommand<object?>(OpenDirections);
        CopyCoordinatesCommand = new RelayCommand(CopyCoordinates);
        OpenGoogleMapsCommand = new RelayCommand(() => OpenCurrentMap("google"));
        OpenOpenStreetMapCommand = new RelayCommand(() => OpenCurrentMap("osm"));
        SetGeofenceCommand = new RelayCommand(SetGeofence);
        ClearGeofenceCommand = new RelayCommand(ClearGeofence);
        ScanAircraftCommand = new RelayCommand(() => _ = ScanAircraftAsync());
        RefreshScannerStatusCommand = new RelayCommand(() => _ = RefreshScannerAvailabilityAsync());

        LoadLocationBook();
        _ = RefreshScannerAvailabilityAsync();
    }

    private void LoadLocationBook()
    {
        _locationBook = LocationStore.Load();

        foreach (var place in _locationBook.Places.OrderByDescending(place => place.SavedAt))
            SavedPlaces.Add(ToSavedPlaceRow(place));

        if (_locationBook.GeofenceEnabled && _locationBook.GeofenceRadiusMeters >= 50)
        {
            _geofenceLatitude = _locationBook.GeofenceLatitude;
            _geofenceLongitude = _locationBook.GeofenceLongitude;
            _geofenceRadiusMeters = _locationBook.GeofenceRadiusMeters;
            GeofenceRadiusText = $"{_geofenceRadiusMeters:0}";
            HasGeofence = true;
            GeofenceStatusText = "Geofence loaded — waiting for a location.";
            GeofenceBrush = WarningBrush;
        }

        SavedPlacesStatusText = SavedPlaces.Count == 0
            ? "No saved places yet."
            : $"{SavedPlaces.Count} saved places.";
    }

    private async Task RefreshScannerAvailabilityAsync()
    {
        var wifi = WifiScanner.GetAvailability();
        WifiAvailabilityText = wifi.State;
        WifiAvailabilityBrush = wifi.IsOn ? AvailableBrush : UnavailableBrush;

        var bluetooth = await BluetoothScanner.GetAvailabilityAsync().ConfigureAwait(true);
        BluetoothAvailabilityText = bluetooth.State;
        BluetoothAvailabilityBrush = bluetooth.IsOn ? AvailableBrush : UnavailableBrush;

        var gps = await LocationScanner.GetAvailabilityAsync().ConfigureAwait(true);
        GpsAvailabilityText = gps.IsOn ? "On" : gps.Detail.Contains("denied", StringComparison.OrdinalIgnoreCase) ? "Denied" : "Off";
        GpsAvailabilityBrush = gps.IsOn ? AvailableBrush : UnavailableBrush;
    }

    private async Task LoadLocationContextAsync(
        double latitude,
        double longitude,
        bool approximate,
        CancellationToken cancellationToken)
    {
        EnvironmentStatusText = "Loading weather, air quality, elevation and sun/moon…";

        try
        {
            var context = await _locationContext.LookupAsync(latitude, longitude, cancellationToken)
                .ConfigureAwait(true);

            if (cancellationToken.IsCancellationRequested)
                return;

            if (context.Weather is { } weather)
            {
                WeatherText = $"{weather.Condition} · {weather.TemperatureC:0} °C";
                WeatherDetailText =
                    $"Feels {weather.FeelsLikeC:0} °C · humidity {weather.HumidityPercent:0}% · wind {weather.WindKph:0.0} km/h";
                if (weather.PrecipitationMm > 0)
                    WeatherDetailText += $" · rain {weather.PrecipitationMm:0.0} mm";
                WeatherForecastText = weather.Forecast;
            }
            else
            {
                WeatherText = "—";
                WeatherDetailText = "Weather unavailable.";
                WeatherForecastText = "—";
            }

            if (context.AirQuality is { } air)
            {
                AirQualityText = $"AQI {air.UsAqi} · {air.Category}";
                AirQualityDetailText = string.Join(
                    " · ",
                    new[]
                    {
                        air.Pm25 is { } pm25 ? $"PM2.5 {pm25:0.0}" : string.Empty,
                        air.Pm10 is { } pm10 ? $"PM10 {pm10:0.0}" : string.Empty,
                        air.Ozone is { } ozone ? $"O₃ {ozone:0.0}" : string.Empty
                    }.Where(part => part.Length > 0));
            }
            else
            {
                AirQualityText = "—";
                AirQualityDetailText = "Air quality unavailable.";
            }

            ElevationText = context.ElevationMeters is { } elevation ? $"{elevation:0} m" : "—";
            TimezoneText = context.TimeZone is { Length: > 0 } timezone
                ? $"{timezone} · UTC{(context.UtcOffsetSeconds is { } offset ? FormatOffset(offset) : "?")}"
                : "—";
            SunriseText = context.SunMoon.Sunrise ?? "—";
            SunsetText = context.SunMoon.Sunset ?? "—";
            DayLengthText = context.SunMoon.DayLength;
            MoonText = $"{context.SunMoon.MoonGlyph} {context.SunMoon.MoonPhase}";
            EnvironmentStatusText = approximate
                ? "IP location is city-level. Weather and air quality are for the surrounding city, not your exact position."
                : context.Note ?? string.Empty;
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            EnvironmentStatusText = $"Environment data unavailable: {ex.Message}";
        }
    }

    private static string FormatOffset(int seconds)
    {
        var span = TimeSpan.FromSeconds(seconds);
        var sign = span < TimeSpan.Zero ? "-" : "+";
        return $"{sign}{Math.Abs(span.Hours)}{(span.Minutes == 0 ? string.Empty : $":{Math.Abs(span.Minutes):00}")}";
    }

    private void CopyCoordinates()
    {
        if (!HasLocationFix || double.IsNaN(LocationLatitude))
            return;

        try
        {
            Clipboard.SetText(LocationCoordinatesText);
            LocationActionStatusText = "Coordinates copied.";
        }
        catch (Exception ex)
        {
            LocationActionStatusText = $"Could not copy coordinates: {ex.Message}";
        }
    }

    private void OpenCurrentMap(string provider)
    {
        if (!HasLocationFix || double.IsNaN(LocationLatitude))
        {
            LocationActionStatusText = "Find a location first.";
            return;
        }

        var lat = LocationLatitude.ToString("0.000000", CultureInfo.InvariantCulture);
        var lon = LocationLongitude.ToString("0.000000", CultureInfo.InvariantCulture);
        var url = provider == "google"
            ? $"https://www.google.com/maps/search/?api=1&query={lat},{lon}"
            : $"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}";

        OpenUrl(url);
    }

    private void OpenDirections(object? parameter)
    {
        if (parameter is not NearbyPlaceRow place || !HasLocationFix)
            return;

        var fromLat = LocationLatitude.ToString("0.000000", CultureInfo.InvariantCulture);
        var fromLon = LocationLongitude.ToString("0.000000", CultureInfo.InvariantCulture);
        var toLat = place.Latitude.ToString("0.000000", CultureInfo.InvariantCulture);
        var toLon = place.Longitude.ToString("0.000000", CultureInfo.InvariantCulture);
        var url = $"https://www.openstreetmap.org/directions?engine=fossgis_osrm_car&route={fromLat}%2C{fromLon}%3B{toLat}%2C{toLon}";

        OpenUrl(url);
        LocationActionStatusText = $"Opened directions to {place.Name}.";
    }

    private void SaveCurrentPlace()
    {
        if (!HasLocationFix || double.IsNaN(LocationLatitude))
        {
            SavedPlacesStatusText = "Find a location before saving a place.";
            return;
        }

        var name = SavedPlaceNameInput.Trim();
        if (name.Length == 0)
        {
            name = LocationAddressText is { Length: > 0 } address && address != "—"
                ? address.Split(',')[0].Trim()
                : LocationCityText is { Length: > 0 } city && city != "—"
                    ? city
                    : LocationCoordinatesText;
        }

        if (_locationBook.Places.Any(place =>
                string.Equals(place.Name, name, StringComparison.OrdinalIgnoreCase)
                && DistanceMeters(place.Latitude, place.Longitude, LocationLatitude, LocationLongitude) < 20))
        {
            SavedPlacesStatusText = "That place is already saved.";
            return;
        }

        var saved = new SavedPlace
        {
            Name = name,
            Latitude = LocationLatitude,
            Longitude = LocationLongitude,
            SavedAt = DateTimeOffset.Now
        };

        _locationBook.Places.Add(saved);
        LocationStore.Save(_locationBook);
        SavedPlaces.Insert(0, ToSavedPlaceRow(saved));
        SavedPlaceNameInput = string.Empty;
        SavedPlacesStatusText = $"Saved “{name}”.";
    }

    private void RemoveSavedPlace(object? parameter)
    {
        if (parameter is not SavedPlaceRow row)
            return;

        _locationBook.Places.RemoveAll(place =>
            string.Equals(place.Name, row.Name, StringComparison.OrdinalIgnoreCase)
            && DistanceMeters(place.Latitude, place.Longitude, row.Latitude, row.Longitude) < 20);

        LocationStore.Save(_locationBook);
        SavedPlaces.Remove(row);
        SavedPlacesStatusText = SavedPlaces.Count == 0 ? "No saved places yet." : $"{SavedPlaces.Count} saved places.";
    }

    private void OpenSavedPlace(object? parameter)
    {
        if (parameter is not SavedPlaceRow place)
            return;

        var lat = place.Latitude.ToString("0.000000", CultureInfo.InvariantCulture);
        var lon = place.Longitude.ToString("0.000000", CultureInfo.InvariantCulture);
        OpenUrl($"https://www.google.com/maps/search/?api=1&query={lat},{lon}");
    }

    private SavedPlaceRow ToSavedPlaceRow(SavedPlace place)
    {
        var distance = HasLocationFix
            ? DistanceText(DistanceMeters(LocationLatitude, LocationLongitude, place.Latitude, place.Longitude))
            : "—";

        return new SavedPlaceRow(
            place.Name,
            $"{place.Latitude:0.00000}, {place.Longitude:0.00000}",
            distance,
            place.Latitude,
            place.Longitude,
            $"{place.Name}\n{place.Latitude:0.00000}, {place.Longitude:0.00000}\nSaved {place.SavedAt.ToLocalTime():dd MMM yyyy HH:mm}");
    }

    private void SetGeofence()
    {
        if (!HasLocationFix || double.IsNaN(LocationLatitude))
        {
            GeofenceStatusText = "Find a location before setting a geofence.";
            GeofenceBrush = WarningBrush;
            return;
        }

        if (!double.TryParse(GeofenceRadiusText, NumberStyles.Float, CultureInfo.CurrentCulture, out var radius)
            || radius < 50 || radius > 50_000)
        {
            GeofenceStatusText = "Enter a radius between 50 and 50,000 metres.";
            GeofenceBrush = WarningBrush;
            return;
        }

        _geofenceLatitude = LocationLatitude;
        _geofenceLongitude = LocationLongitude;
        _geofenceRadiusMeters = radius;
        HasGeofence = true;
        _lastGeofenceInside = null;
        GeofenceAlerts.Clear();

        _locationBook.GeofenceEnabled = true;
        _locationBook.GeofenceLatitude = _geofenceLatitude;
        _locationBook.GeofenceLongitude = _geofenceLongitude;
        _locationBook.GeofenceRadiusMeters = radius;
        LocationStore.Save(_locationBook);

        UpdateGeofenceStatus(LocationLatitude, LocationLongitude);
    }

    private void ClearGeofence()
    {
        HasGeofence = false;
        _lastGeofenceInside = null;
        GeofenceAlerts.Clear();
        GeofenceStatusText = "No geofence set.";
        GeofenceBrush = NeutralBrush;

        _locationBook.GeofenceEnabled = false;
        LocationStore.Save(_locationBook);
    }

    private void UpdateGeofenceStatus(double latitude, double longitude)
    {
        if (!HasGeofence)
            return;

        var distance = DistanceMeters(_geofenceLatitude, _geofenceLongitude, latitude, longitude);
        var inside = distance <= _geofenceRadiusMeters;

        GeofenceStatusText = inside
            ? $"Inside the {_geofenceRadiusMeters:0} m geofence · {DistanceText(distance)} from centre"
            : $"OUTSIDE the {_geofenceRadiusMeters:0} m geofence · {DistanceText(distance)} from centre — alert";
        GeofenceBrush = inside ? AvailableBrush : UnavailableBrush;

        if (_lastGeofenceInside is { } wasInside && wasInside != inside)
        {
            var message = inside
                ? $"Entered the {_geofenceRadiusMeters:0} m geofence"
                : $"LEFT the {_geofenceRadiusMeters:0} m geofence";

            GeofenceAlerts.Insert(0, new GeofenceAlertRow(
                DateTime.Now.ToString("HH:mm:ss"),
                message,
                inside ? AvailableBrush : UnavailableBrush));

            while (GeofenceAlerts.Count > 20)
                GeofenceAlerts.RemoveAt(GeofenceAlerts.Count - 1);

            if (!inside)
            {
                try
                {
                    SystemSounds.Exclamation.Play();
                }
                catch (Exception)
                {
                }
            }
        }

        _lastGeofenceInside = inside;
    }

    private async Task ScanAircraftAsync()
    {
        if (IsAircraftScanning)
            return;

        if (double.IsNaN(LocationLatitude) || double.IsNaN(LocationLongitude))
        {
            AircraftStatusText = "Find a GPS location in the GPS tab first.";
            AircraftEmptyTitle = "No location";
            AircraftEmptyText = "The aircraft scan needs a centre point from the GPS tab.";
            return;
        }

        Aircraft.Clear();
        OnPropertyChanged(nameof(HasAircraftResults));
        OnPropertyChanged(nameof(ShowAircraftEmpty));
        AircraftMapPlaces = [];
        AircraftSummaryText = string.Empty;
        AircraftStatusText = "Searching free ADS-B data around the last GPS fix…";
        AircraftEmptyTitle = "Scanning…";
        AircraftEmptyText = "Looking for aircraft and helicopters broadcasting ADS-B.";
        IsAircraftScanning = true;
        _aircraftCts = new CancellationTokenSource();

        try
        {
            var result = await Task.Run(() => _aircraftScanner.ScanAsync(
                    LocationLatitude,
                    LocationLongitude,
                    AircraftScanner.DefaultRadiusNm,
                    _aircraftCts.Token))
                .ConfigureAwait(true);

            foreach (var aircraft in result.Aircraft)
                Aircraft.Add(ToAircraftRow(aircraft));

            AircraftMapPlaces = result.Aircraft
                .Select(aircraft => new NearbyPlace(
                    aircraft.Callsign,
                    aircraft.Category,
                    "Aircraft",
                    aircraft.Latitude,
                    aircraft.Longitude,
                    aircraft.DistanceMeters,
                    aircraft.BearingDegrees))
                .ToArray();

            AircraftSummaryText = result.Aircraft.Count == 0
                ? string.Empty
                : $"{result.Aircraft.Count} aircraft · nearest {DistanceText(result.Aircraft[0].DistanceMeters)}";

            AircraftStatusText = result.Note
                ?? $"Last scan {DateTime.Now:HH:mm:ss} · {result.Duration.TotalSeconds:0.0} s · {result.RadiusNauticalMiles:0} nm";
            AircraftEmptyTitle = "No aircraft found";
            AircraftEmptyText = result.Note
                ?? "No aircraft were broadcasting ADS-B in this area.";
        }
        catch (OperationCanceledException)
        {
            AircraftStatusText = "Aircraft scan cancelled.";
            AircraftEmptyTitle = "Scan cancelled";
            AircraftEmptyText = "The ADS-B request was stopped.";
        }
        catch (Exception ex)
        {
            AircraftStatusText = $"Aircraft scan failed: {ex.Message}";
            AircraftEmptyTitle = "Aircraft scan failed";
            AircraftEmptyText = ex.Message;
        }
        finally
        {
            _aircraftCts?.Dispose();
            _aircraftCts = null;
            IsAircraftScanning = false;
            OnPropertyChanged(nameof(HasAircraftResults));
            OnPropertyChanged(nameof(ShowAircraftEmpty));
        }
    }

    private static AircraftRow ToAircraftRow(AircraftInfo aircraft) => new(
        aircraft.Callsign.Length > 0 ? aircraft.Callsign : "—",
        aircraft.AircraftType.Length > 0 ? aircraft.AircraftType : "—",
        aircraft.Category,
        aircraft.AltitudeFeet is { } altitude ? $"{altitude:0} ft" : "—",
        aircraft.SpeedKnots is { } speed ? $"{speed:0} kt" : "—",
        aircraft.Heading is { } heading ? $"{heading:0}° {Compass(heading)}" : "—",
        DistanceText(aircraft.DistanceMeters),
        aircraft.Squawk.Length > 0 ? aircraft.Squawk : "—",
        aircraft.Latitude,
        aircraft.Longitude,
        AircraftRow.BrushFor(aircraft.Category),
        $"{aircraft.Callsign}\n{aircraft.AircraftType} · {aircraft.Category}\n{aircraft.Registration}\n{aircraft.Latitude:0.00000}, {aircraft.Longitude:0.00000}\n{DistanceText(aircraft.DistanceMeters)} away · {Compass(aircraft.BearingDegrees)} ({aircraft.BearingDegrees:0}°)\n{(aircraft.AltitudeFeet is { } alt ? $"{alt:0} ft" : "altitude unknown")} · {(aircraft.SpeedKnots is { } gs ? $"{gs:0} kt" : "speed unknown")}\nSquawk {aircraft.Squawk}");

    private void RefreshSavedPlaceDistances()
    {
        if (!HasLocationFix || double.IsNaN(LocationLatitude) || SavedPlaces.Count == 0)
            return;

        var updated = SavedPlaces
            .Select(row => row with
            {
                Distance = DistanceText(DistanceMeters(
                    LocationLatitude,
                    LocationLongitude,
                    row.Latitude,
                    row.Longitude))
            })
            .ToArray();

        SavedPlaces.Clear();
        foreach (var row in updated)
            SavedPlaces.Add(row);
    }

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

    private static double ToRadians(double degrees) => degrees * Math.PI / 180;

    private static void OpenUrl(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
        }
    }

    private static Brush FrozenBrush(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}
