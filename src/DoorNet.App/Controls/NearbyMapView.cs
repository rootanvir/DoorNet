using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using DoorNet.Capture;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;

namespace DoorNet.App.Controls;

/// <summary>
/// A compact OpenStreetMap view for the GPS tab: OSM tiles around the current fix with the
/// user's position and nearby places overlaid. The WebView is only used for drawing; the
/// address and place list remain native WPF controls.
/// </summary>
public sealed class NearbyMapView : Grid
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static readonly DependencyProperty CenterLatitudeProperty = DependencyProperty.Register(
        nameof(CenterLatitude),
        typeof(double),
        typeof(NearbyMapView),
        new FrameworkPropertyMetadata(double.NaN, OnMapDataChanged));

    public static readonly DependencyProperty CenterLongitudeProperty = DependencyProperty.Register(
        nameof(CenterLongitude),
        typeof(double),
        typeof(NearbyMapView),
        new FrameworkPropertyMetadata(double.NaN, OnMapDataChanged));

    public static readonly DependencyProperty PlacesProperty = DependencyProperty.Register(
        nameof(Places),
        typeof(IReadOnlyList<NearbyPlace>),
        typeof(NearbyMapView),
        new FrameworkPropertyMetadata(null, OnMapDataChanged));

    public static readonly DependencyProperty ApproximateProperty = DependencyProperty.Register(
        nameof(Approximate),
        typeof(bool),
        typeof(NearbyMapView),
        new FrameworkPropertyMetadata(false, OnMapDataChanged));

    public static readonly DependencyProperty ZoomProperty = DependencyProperty.Register(
        nameof(Zoom),
        typeof(int),
        typeof(NearbyMapView),
        new FrameworkPropertyMetadata(0, OnMapDataChanged));

    private readonly WebView2 _web = new();
    private readonly Border _fallback;
    private readonly TextBlock _fallbackText;
    private bool _ready;
    private bool _failed;

    public NearbyMapView()
    {
        _fallbackText = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            TextAlignment = TextAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(24)
        };

        _fallbackText.SetResourceReference(TextBlock.ForegroundProperty, "TextMutedBrush");

        _fallback = new Border
        {
            Visibility = Visibility.Collapsed,
            Child = _fallbackText
        };

        Children.Add(_web);
        Children.Add(_fallback);

        Loaded += async (_, _) => await InitializeAsync();
        IsVisibleChanged += async (_, args) =>
        {
            if (args.NewValue is true)
                await InitializeAsync();

            Render();
        };
    }

    public double CenterLatitude
    {
        get => (double)GetValue(CenterLatitudeProperty);
        set => SetValue(CenterLatitudeProperty, value);
    }

    public double CenterLongitude
    {
        get => (double)GetValue(CenterLongitudeProperty);
        set => SetValue(CenterLongitudeProperty, value);
    }

    public IReadOnlyList<NearbyPlace>? Places
    {
        get => (IReadOnlyList<NearbyPlace>?)GetValue(PlacesProperty);
        set => SetValue(PlacesProperty, value);
    }

    public bool Approximate
    {
        get => (bool)GetValue(ApproximateProperty);
        set => SetValue(ApproximateProperty, value);
    }

    public int Zoom
    {
        get => (int)GetValue(ZoomProperty);
        set => SetValue(ZoomProperty, value);
    }

    private static void OnMapDataChanged(DependencyObject source, DependencyPropertyChangedEventArgs args) =>
        ((NearbyMapView)source).Render();

    private async Task InitializeAsync()
    {
        if (_ready || _failed)
            return;

        try
        {
            await _web.EnsureCoreWebView2Async();

            var core = _web.CoreWebView2;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsZoomControlEnabled = false;
            core.Settings.UserAgent = "DoorNet/0.1 (Windows; nearby map)";

            _ready = true;
            Render();
        }
        catch (Exception ex)
        {
            _failed = true;
            _web.Visibility = Visibility.Collapsed;
            _fallback.Visibility = Visibility.Visible;
            _fallbackText.Text =
                $"The nearby map could not start. Install the Microsoft Edge WebView2 Runtime to see OpenStreetMap tiles.\n\n{ex.Message}";
        }
    }

    private void Render()
    {
        if (!_ready)
            return;

        if (double.IsNaN(CenterLatitude) || double.IsNaN(CenterLongitude))
        {
            _web.NavigateToString(PlaceholderHtml);
            return;
        }

        _web.NavigateToString(BuildHtml(CenterLatitude, CenterLongitude, Places ?? [], Approximate, Zoom));
    }

    private static string BuildHtml(
        double latitude,
        double longitude,
        IReadOnlyList<NearbyPlace> places,
        bool approximate,
        int requestedZoom)
    {
        var zoom = requestedZoom > 0 ? requestedZoom : ZoomFor(places);
        var placesJson = JsonSerializer.Serialize(
                places.Select(place => new
                {
                    place.Name,
                    place.Category,
                    place.Group,
                    place.Latitude,
                    place.Longitude,
                    place.DistanceMeters
                }),
                JsonOptions)
            .Replace("</", "<\\/", StringComparison.Ordinal);

        var lat = latitude.ToString("0.000000", CultureInfo.InvariantCulture);
        var lon = longitude.ToString("0.000000", CultureInfo.InvariantCulture);

        return $$"""
            <!DOCTYPE html>
            <html>
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width,initial-scale=1">
            <style>
              html, body { margin: 0; height: 100%; overflow: hidden; background: #e8eef3; font-family: "Segoe UI", sans-serif; }
              #map { position: absolute; inset: 0; overflow: hidden; }
              .tile { position: absolute; width: 256px; height: 256px; pointer-events: none; user-select: none; }
              .marker {
                position: absolute; width: 11px; height: 11px; border-radius: 50%;
                border: 2px solid rgba(255,255,255,.95); box-shadow: 0 1px 4px rgba(0,0,0,.35);
                transform: translate(-50%,-50%); z-index: 3;
              }
              .marker.me {
                width: 16px; height: 16px; background: #1b78ff; z-index: 4;
                box-shadow: 0 0 0 7px rgba(27,120,255,.18), 0 1px 5px rgba(0,0,0,.4);
              }
              .me-label {
                position: absolute; left: 50%; top: 20px; transform: translateX(-50%);
                white-space: nowrap; font-size: 11px; font-weight: 600; color: #0b2d57;
                background: rgba(255,255,255,.9); border-radius: 5px; padding: 2px 5px;
              }
              #legend {
                position: absolute; left: 10px; top: 10px; z-index: 5;
                background: rgba(15,25,35,.82); color: #eaf2f9; border-radius: 7px;
                padding: 7px 9px; font-size: 11px; line-height: 1.5;
              }
              #legend b { font-size: 11.5px; }
              #badge { color: #ffd27a; font-size: 10px; }
              #attr {
                position: absolute; right: 5px; bottom: 4px; z-index: 5;
                background: rgba(255,255,255,.82); color: #26343f;
                font-size: 9px; padding: 1px 4px; border-radius: 3px;
              }
              #empty {
                position: absolute; inset: 0; display: none; align-items: center; justify-content: center;
                color: #5a6c7e; font-size: 12px; text-align: center; padding: 20px;
              }
            </style>
            </head>
            <body>
            <div id="map"></div>
            <div id="legend">
              <b>Near me</b><br>
              <span id="count">0 places</span>
              <div id="badge" style="display:{{(approximate ? "block" : "none")}}">Approximate IP location</div>
            </div>
            <div id="attr">© OpenStreetMap contributors</div>

            <script>
              const center = { lat: {{lat}}, lon: {{lon}} };
              const places = {{placesJson}};
              const approximate = {{(approximate ? "true" : "false")}};
              const tileSize = 256;
              const zoom = {{zoom}};

              const map = document.getElementById('map');
              const count = document.getElementById('count');

              const scale = Math.pow(2, zoom);
              const centerX = lonToPixel(center.lon);
              const centerY = latToPixel(center.lat);

              function lonToPixel(lon) { return (lon + 180) / 360 * scale * tileSize; }
              function latToPixel(lat) {
                const radians = lat * Math.PI / 180;
                return (1 - Math.log(Math.tan(radians) + 1 / Math.cos(radians)) / Math.PI) / 2 * scale * tileSize;
              }

              function groupColor(group) {
                switch (group) {
                  case 'Food': return '#f5b95c';
                  case 'Shopping': return '#4c9bff';
                  case 'Health': return '#f27983';
                  case 'Transport': return '#35e08e';
                  case 'Leisure': return '#2dd4bf';
                  case 'Services': return '#a78bfa';
                  case 'Travel': return '#e879c7';
                  case 'Aircraft': return '#ff7a45';
                  default: return '#5a6c7e';
                }
              }

              function distanceText(meters) {
                return meters < 1000 ? Math.round(meters) + ' m' : (meters / 1000).toFixed(1) + ' km';
              }

              function drawTile(x, y, width, height) {
                const wrapped = ((x % scale) + scale) % scale;
                const img = document.createElement('img');
                img.className = 'tile';
                img.src = `https://tile.openstreetmap.org/${zoom}/${wrapped}/${y}.png`;
                img.style.left = (x * tileSize - centerX + width / 2) + 'px';
                img.style.top = (y * tileSize - centerY + height / 2) + 'px';
                img.draggable = false;
                map.appendChild(img);
              }

              function drawMarker(lat, lon, title, group, isMe, width, height) {
                const marker = document.createElement('div');
                marker.className = 'marker' + (isMe ? ' me' : '');
                if (!isMe) marker.style.background = groupColor(group);
                marker.style.left = (lonToPixel(lon) - centerX + width / 2) + 'px';
                marker.style.top = (latToPixel(lat) - centerY + height / 2) + 'px';
                marker.title = title;

                if (isMe) {
                  const label = document.createElement('div');
                  label.className = 'me-label';
                  label.textContent = 'You';
                  marker.appendChild(label);
                }

                map.appendChild(marker);
              }

              function draw() {
                const width = window.innerWidth;
                const height = window.innerHeight;
                map.innerHTML = '';

                const firstX = Math.floor((centerX - width / 2) / tileSize);
                const lastX = Math.floor((centerX + width / 2) / tileSize);
                const firstY = Math.max(0, Math.floor((centerY - height / 2) / tileSize));
                const lastY = Math.min(scale - 1, Math.floor((centerY + height / 2) / tileSize));

                for (let y = firstY; y <= lastY; y++) {
                  for (let x = firstX; x <= lastX; x++) {
                    drawTile(x, y, width, height);
                  }
                }

                drawMarker(center.lat, center.lon, 'Your location', 'Other', true, width, height);

                for (const place of places) {
                  drawMarker(
                    place.latitude,
                    place.longitude,
                    place.name + '\n' + place.category + ' · ' + distanceText(place.distanceMeters),
                    place.group,
                    false,
                    width,
                    height);
                }

                count.textContent = places.length + (places.length === 1 ? ' place' : ' places');
              }

              window.addEventListener('resize', draw);
              draw();
            </script>
            </body>
            </html>
            """;
    }

    private static int ZoomFor(IReadOnlyList<NearbyPlace> places)
    {
        if (places.Count == 0)
            return 14;

        var farthest = places.Max(place => place.DistanceMeters);
        return farthest switch
        {
            < 450 => 17,
            < 1100 => 16,
            < 2200 => 15,
            < 5_000 => 14,
            < 12_000 => 13,
            < 25_000 => 12,
            < 60_000 => 11,
            < 120_000 => 10,
            < 250_000 => 9,
            _ => 8
        };
    }

    private const string PlaceholderHtml = """
        <!DOCTYPE html>
        <html>
        <head>
        <meta charset="utf-8">
        <style>
          html, body { margin: 0; height: 100%; overflow: hidden; background: #e8eef3; }
          body { display: flex; align-items: center; justify-content: center;
                 font-family: "Segoe UI", sans-serif; color: #5a6c7e; font-size: 12px; text-align: center; padding: 20px; }
        </style>
        </head>
        <body>Find a location to show the nearby map.</body>
        </html>
        """;
}
