using System.Diagnostics;
using System.Globalization;
using System.Windows;
using System.Windows.Media;
using DoorNet.Core.Formatting;
using DoorNet.Core.Models;

namespace DoorNet.App.Controls;

/// <summary>
/// Dependency-free dual-series throughput chart. Draws a filled download area, an upload
/// line and a byte-scaled grid in a single <see cref="OnRender"/> pass, so a 1 Hz update
/// costs no visual tree churn. Brushes are dependency properties so the theme can switch
/// without rebuilding the control.
/// </summary>
public sealed class ThroughputChart : FrameworkElement
{
    private static readonly Brush DefaultDownload = Frozen("#35E08E");
    private static readonly Brush DefaultUpload = Frozen("#4C9BFF");
    private static readonly Brush DefaultGrid = Frozen("#1B2733");
    private static readonly Brush DefaultLabel = Frozen("#5A6C7E");

    public static readonly DependencyProperty PointsProperty = DependencyProperty.Register(
        nameof(Points),
        typeof(IReadOnlyList<ThroughputPoint>),
        typeof(ThroughputChart),
        new FrameworkPropertyMetadata(
            null,
            FrameworkPropertyMetadataOptions.AffectsRender,
            OnPointsChanged));

    public static readonly DependencyProperty CapacityProperty = DependencyProperty.Register(
        nameof(Capacity),
        typeof(int),
        typeof(ThroughputChart),
        new FrameworkPropertyMetadata(90, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty DownloadBrushProperty = DependencyProperty.Register(
        nameof(DownloadBrush),
        typeof(Brush),
        typeof(ThroughputChart),
        new FrameworkPropertyMetadata(DefaultDownload, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty UploadBrushProperty = DependencyProperty.Register(
        nameof(UploadBrush),
        typeof(Brush),
        typeof(ThroughputChart),
        new FrameworkPropertyMetadata(DefaultUpload, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty GridBrushProperty = DependencyProperty.Register(
        nameof(GridBrush),
        typeof(Brush),
        typeof(ThroughputChart),
        new FrameworkPropertyMetadata(DefaultGrid, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty LabelBrushProperty = DependencyProperty.Register(
        nameof(LabelBrush),
        typeof(Brush),
        typeof(ThroughputChart),
        new FrameworkPropertyMetadata(DefaultLabel, FrameworkPropertyMetadataOptions.AffectsRender));

    private static readonly Typeface LabelTypeface = new("Segoe UI");

    private const double AxisTransitionSeconds = 0.45;

    private IReadOnlyList<ThroughputPoint>? _targetPoints;
    private double _axisFrom = 4096;
    private double _axisTo = 4096;
    private double _displayAxisMax = 4096;
    private double _sessionPeak;
    private long _axisStarted;
    private bool _axisAnimating;
    private bool _renderingHooked;
    private double _dotDownload = double.NaN;
    private double _dotUpload = double.NaN;
    private long _dotTicks;

    private readonly record struct RenderSample(double Slot, double Download, double Upload);

    public ThroughputChart()
    {
        Loaded += (_, _) => UpdateRendering();
        Unloaded += (_, _) => StopRendering();
        IsVisibleChanged += (_, _) => UpdateRendering();
    }

    public IReadOnlyList<ThroughputPoint>? Points
    {
        get => (IReadOnlyList<ThroughputPoint>?)GetValue(PointsProperty);
        set => SetValue(PointsProperty, value);
    }

    public int Capacity
    {
        get => (int)GetValue(CapacityProperty);
        set => SetValue(CapacityProperty, value);
    }

    public Brush DownloadBrush
    {
        get => (Brush)GetValue(DownloadBrushProperty);
        set => SetValue(DownloadBrushProperty, value);
    }

    public Brush UploadBrush
    {
        get => (Brush)GetValue(UploadBrushProperty);
        set => SetValue(UploadBrushProperty, value);
    }

    public Brush GridBrush
    {
        get => (Brush)GetValue(GridBrushProperty);
        set => SetValue(GridBrushProperty, value);
    }

    public Brush LabelBrush
    {
        get => (Brush)GetValue(LabelBrushProperty);
        set => SetValue(LabelBrushProperty, value);
    }

    protected override void OnRender(DrawingContext dc)
    {
        var width = ActualWidth;
        var height = ActualHeight;
        if (width <= 8 || height <= 8)
            return;

        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;

        const double gutter = 62;
        const double rightPad = 10;
        const double topPad = 10;
        const double bottomPad = 20;

        var plot = new Rect(
            gutter,
            topPad,
            Math.Max(1, width - gutter - rightPad),
            Math.Max(1, height - topPad - bottomPad));

        var axisMax = CurrentAxisMax();
        var points = BuildFrame();
        DrawGrid(dc, plot, axisMax, dpi);

        if (points.Count <= 1)
            return;

        var capacity = Math.Max(2, Capacity);
        var step = plot.Width / (capacity - 1);

        double X(double slot) => plot.Right - (slot * step);
        double Y(double value) => plot.Bottom - (Math.Clamp(value / axisMax, 0, 1) * plot.Height);

        dc.PushClip(new RectangleGeometry(plot));

        var downloadPoints = BuildSeries(points, X, Y, p => p.Download);
        var uploadPoints = BuildSeries(points, X, Y, p => p.Upload);

        var downloadGeometry = new StreamGeometry();
        using (var ctx = downloadGeometry.Open())
        {
            ctx.BeginFigure(new Point(downloadPoints[0].X, plot.Bottom), isFilled: true, isClosed: true);
            ctx.LineTo(downloadPoints[0], isStroked: true, isSmoothJoin: false);
            AppendSmoothPath(ctx, downloadPoints);
            ctx.LineTo(new Point(downloadPoints[^1].X, plot.Bottom), isStroked: true, isSmoothJoin: false);
        }

        downloadGeometry.Freeze();

        var downloadColor = SolidColorOf(DownloadBrush, "#35E08E");
        var areaBrush = new LinearGradientBrush(
            Color.FromArgb(0x55, downloadColor.R, downloadColor.G, downloadColor.B),
            Color.FromArgb(0x00, downloadColor.R, downloadColor.G, downloadColor.B),
            new Point(0, 0),
            new Point(0, 1));
        areaBrush.Freeze();

        dc.DrawGeometry(areaBrush, null, downloadGeometry);
        dc.DrawGeometry(null, CreateLinePen(DownloadBrush, 2.0), BuildSmoothLine(downloadPoints));
        dc.DrawGeometry(null, CreateLinePen(UploadBrush, 1.6), BuildSmoothLine(uploadPoints));

        var (edgeDownload, edgeUpload) = LeadingValues(points);
        SmoothHead(edgeDownload, edgeUpload);
        DrawEndpoint(dc, new Point(plot.Right, Y(_dotDownload)), DownloadBrush);
        DrawEndpoint(dc, new Point(plot.Right, Y(_dotUpload)), UploadBrush);

        dc.Pop();
    }

    private static void OnPointsChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is ThroughputChart chart)
            chart.BeginTransition((IReadOnlyList<ThroughputPoint>?)e.NewValue);
    }

    /// <summary>
    /// Applies a new sample window. Horizontal motion is time-based, so this only refreshes
    /// the target data and eases the Y-axis scale; it never starts or stops the scroll.
    /// </summary>
    private void BeginTransition(IReadOnlyList<ThroughputPoint>? points)
    {
        _targetPoints = points;

        var slots = Math.Max(1, Capacity - 1);
        var window = Math.Max(2, slots);
        var now = DateTimeOffset.Now;
        var peak = 0d;

        if (points is { Count: > 0 })
        {
            foreach (var point in points)
            {
                if ((now - point.Timestamp).TotalSeconds <= window)
                    peak = Math.Max(peak, Math.Max(point.DownloadBytesPerSecond, point.UploadBytesPerSecond));
            }
        }

        if (points is not { Count: > 0 })
        {
            _sessionPeak = 0;
            _axisFrom = 4096;
            _axisTo = 4096;
            _displayAxisMax = 4096;
            _axisAnimating = false;
            _dotDownload = double.NaN;
            _dotUpload = double.NaN;
            _dotTicks = 0;
            StopRendering();
            InvalidateVisual();
            return;
        }

        // Keep the scale stable instead of shrinking with every sample. A new session high
        // expands it once; otherwise the grid, line and head dots stay on one scale.
        _sessionPeak = Math.Max(_sessionPeak, peak);
        var targetAxis = ChartMath.NiceMax(_sessionPeak);

        if (points is not { Count: > 1 })
        {
            _axisFrom = targetAxis;
            _axisTo = targetAxis;
            _displayAxisMax = targetAxis;
            _axisAnimating = false;
            StopRendering();
            InvalidateVisual();
            return;
        }

        if (Math.Abs(targetAxis - _displayAxisMax) < 0.001)
        {
            _axisFrom = targetAxis;
            _axisTo = targetAxis;
            _displayAxisMax = targetAxis;
            _axisAnimating = false;
        }
        else
        {
            _axisFrom = CurrentAxisMax();
            _axisTo = targetAxis;
            _axisStarted = Stopwatch.GetTimestamp();
            _axisAnimating = true;
        }

        UpdateRendering();
        InvalidateVisual();
    }

    /// <summary>Constant-speed, time-based slots: one sample slot per second.</summary>
    private List<RenderSample> BuildFrame()
    {
        var target = _targetPoints;
        if (target is not { Count: > 0 })
            return [];

        var slots = Math.Max(1, Capacity - 1);
        var window = Math.Max(2, slots);
        var now = DateTimeOffset.Now;
        var frame = new List<RenderSample>(target.Count);

        // Keep the newest sample one interval off the right edge. The line then always
        // crosses the edge, so the head dots can sit there and move continuously.
        const double leadSeconds = 1.0;

        foreach (var point in target)
        {
            var age = Math.Max(0, (now - point.Timestamp).TotalSeconds);
            frame.Add(new RenderSample(
                (age - leadSeconds) / window * slots,
                point.DownloadBytesPerSecond,
                point.UploadBytesPerSecond));
        }

        return frame;
    }

    /// <summary>
    /// A very short low-pass filter for the head dots. The line remains untouched; the dots
    /// absorb the tiny per-frame edge changes that read as shaking.
    /// </summary>
    private void SmoothHead(double download, double upload)
    {
        var now = Stopwatch.GetTimestamp();
        if (double.IsNaN(_dotDownload) || _dotTicks == 0)
        {
            _dotDownload = download;
            _dotUpload = upload;
            _dotTicks = now;
            return;
        }

        var elapsed = (now - _dotTicks) / (double)Stopwatch.Frequency;
        _dotTicks = now;
        if (elapsed <= 0 || elapsed > 0.5)
        {
            _dotDownload = download;
            _dotUpload = upload;
            return;
        }

        // ~0.16 s time constant: responsive, but no visible jitter.
        var alpha = 1 - Math.Exp(-elapsed / 0.16);
        _dotDownload += (download - _dotDownload) * alpha;
        _dotUpload += (upload - _dotUpload) * alpha;
    }

    /// <summary>Value of the polyline where it crosses the right edge of the plot.</summary>
    private static (double Download, double Upload) LeadingValues(IReadOnlyList<RenderSample> points)
    {
        for (var i = 1; i < points.Count; i++)
        {
            var older = points[i - 1];
            var newer = points[i];

            if (older.Slot < 0 || newer.Slot > 0)
                continue;

            var span = older.Slot - newer.Slot;
            var amount = span <= 0 ? 0 : older.Slot / span;
            return (
                Lerp(older.Download, newer.Download, amount),
                Lerp(older.Upload, newer.Upload, amount));
        }

        var last = points[^1];
        return (last.Download, last.Upload);
    }

    private double CurrentAxisMax()
    {
        if (!_axisAnimating)
            return _displayAxisMax;

        var elapsed = (Stopwatch.GetTimestamp() - _axisStarted) / (double)Stopwatch.Frequency;
        var progress = Math.Clamp(elapsed / AxisTransitionSeconds, 0, 1);

        if (progress >= 1)
        {
            _axisAnimating = false;
            _displayAxisMax = _axisTo;
            return _displayAxisMax;
        }

        _displayAxisMax = Lerp(_axisFrom, _axisTo, progress);
        return _displayAxisMax;
    }

    private static double Lerp(double from, double to, double amount) =>
        from + ((to - from) * amount);

    private void UpdateRendering()
    {
        if (IsVisible && _targetPoints is { Count: > 1 } && HasSignal())
            StartRendering();
        else
            StopRendering();

        InvalidateVisual();
    }

    /// <summary>An idle all-zero chart has no motion, so it does not need a render loop.</summary>
    private bool HasSignal() =>
        _targetPoints is { } points
        && points.Any(point => point.DownloadBytesPerSecond > 0.5 || point.UploadBytesPerSecond > 0.5);

    private void StartRendering()
    {
        if (_renderingHooked)
            return;

        CompositionTarget.Rendering += OnRendering;
        _renderingHooked = true;
    }

    private void StopRendering()
    {
        if (!_renderingHooked)
            return;

        CompositionTarget.Rendering -= OnRendering;
        _renderingHooked = false;
    }

    private void OnRendering(object? sender, EventArgs e)
    {
        if (!IsVisible || _targetPoints is not { Count: > 1 } || !HasSignal())
        {
            StopRendering();
            return;
        }

        InvalidateVisual();
    }

    private void DrawGrid(DrawingContext dc, Rect plot, double axisMax, double dpi)
    {
        var gridPen = new Pen(GridBrush, 1);
        gridPen.Freeze();

        var labelBrush = LabelBrush;

        for (var i = 0; i <= 4; i++)
        {
            var y = plot.Bottom - (i * plot.Height / 4);
            dc.DrawLine(gridPen, new Point(plot.Left, y), new Point(plot.Right, y));

            var (value, unit) = ByteFormatter.SplitRate(axisMax * i / 4);
            var text = new FormattedText(
                $"{value} {unit}",
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                LabelTypeface,
                9.5,
                labelBrush,
                dpi);

            dc.DrawText(text, new Point(plot.Left - 8 - text.Width, y - (text.Height / 2)));
        }
    }

    private static List<Point> BuildSeries(
        IReadOnlyList<RenderSample> points,
        Func<double, double> x,
        Func<double, double> y,
        Func<RenderSample, double> select)
    {
        var series = new List<Point>(points.Count);

        for (var i = 0; i < points.Count; i++)
            series.Add(new Point(x(points[i].Slot), y(select(points[i]))));

        return series;
    }

    /// <summary>
    /// Catmull-Rom spline through the samples, emitted as cubic Beziers so a 1 s spike
    /// eases in and out instead of drawing a hard triangle.
    /// </summary>
    private static void AppendSmoothPath(StreamGeometryContext ctx, IReadOnlyList<Point> path)
    {
        for (var i = 0; i < path.Count - 1; i++)
        {
            var p0 = path[Math.Max(0, i - 1)];
            var p1 = path[i];
            var p2 = path[i + 1];
            var p3 = path[Math.Min(path.Count - 1, i + 2)];

            var c1 = new Point(p1.X + ((p2.X - p0.X) / 6.0), p1.Y + ((p2.Y - p0.Y) / 6.0));
            var c2 = new Point(p2.X - ((p3.X - p1.X) / 6.0), p2.Y - ((p3.Y - p1.Y) / 6.0));

            ctx.BezierTo(c1, c2, p2, isStroked: true, isSmoothJoin: true);
        }
    }

    private static StreamGeometry BuildSmoothLine(IReadOnlyList<Point> path)
    {
        var geometry = new StreamGeometry();

        using (var ctx = geometry.Open())
        {
            ctx.BeginFigure(path[0], isFilled: false, isClosed: false);
            AppendSmoothPath(ctx, path);
        }

        geometry.Freeze();
        return geometry;
    }

    private static Pen CreateLinePen(Brush brush, double thickness)
    {
        var pen = new Pen(brush, thickness)
        {
            LineJoin = PenLineJoin.Round,
            StartLineCap = PenLineCap.Round,
            EndLineCap = PenLineCap.Round
        };
        pen.Freeze();
        return pen;
    }

    private static void DrawEndpoint(DrawingContext dc, Point center, Brush brush) =>
        dc.DrawEllipse(brush, null, center, 3, 3);

    private static Color SolidColorOf(Brush brush, string fallback)
    {
        if (brush is SolidColorBrush solid)
            return solid.Color;

        return (Color)ColorConverter.ConvertFromString(fallback);
    }

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}
