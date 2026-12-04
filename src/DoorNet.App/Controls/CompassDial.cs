using System.Globalization;
using System.Windows;
using System.Windows.Media;

namespace DoorNet.App.Controls;

/// <summary>
/// Small compass rose with a heading needle and the current speed in the centre.
/// NaN means "no fix" and renders the dial without a needle.
/// </summary>
public sealed class CompassDial : FrameworkElement
{
    public static readonly DependencyProperty HeadingProperty = DependencyProperty.Register(
        nameof(Heading),
        typeof(double),
        typeof(CompassDial),
        new FrameworkPropertyMetadata(double.NaN, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty SpeedMetersPerSecondProperty = DependencyProperty.Register(
        nameof(SpeedMetersPerSecond),
        typeof(double),
        typeof(CompassDial),
        new FrameworkPropertyMetadata(double.NaN, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty RingBrushProperty = DependencyProperty.Register(
        nameof(RingBrush),
        typeof(Brush),
        typeof(CompassDial),
        new FrameworkPropertyMetadata(Frozen("#405263"), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty NeedleBrushProperty = DependencyProperty.Register(
        nameof(NeedleBrush),
        typeof(Brush),
        typeof(CompassDial),
        new FrameworkPropertyMetadata(Frozen("#35E08E"), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty TextBrushProperty = DependencyProperty.Register(
        nameof(TextBrush),
        typeof(Brush),
        typeof(CompassDial),
        new FrameworkPropertyMetadata(Frozen("#C7D4E0"), FrameworkPropertyMetadataOptions.AffectsRender));

    private static readonly Typeface LabelTypeface =
        new(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);

    private static readonly Typeface ValueTypeface =
        new(new FontFamily("Segoe UI Variable Display, Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);

    public double Heading
    {
        get => (double)GetValue(HeadingProperty);
        set => SetValue(HeadingProperty, value);
    }

    public double SpeedMetersPerSecond
    {
        get => (double)GetValue(SpeedMetersPerSecondProperty);
        set => SetValue(SpeedMetersPerSecondProperty, value);
    }

    public Brush RingBrush
    {
        get => (Brush)GetValue(RingBrushProperty);
        set => SetValue(RingBrushProperty, value);
    }

    public Brush NeedleBrush
    {
        get => (Brush)GetValue(NeedleBrushProperty);
        set => SetValue(NeedleBrushProperty, value);
    }

    public Brush TextBrush
    {
        get => (Brush)GetValue(TextBrushProperty);
        set => SetValue(TextBrushProperty, value);
    }

    protected override void OnRender(DrawingContext dc)
    {
        var size = Math.Min(ActualWidth, ActualHeight);
        if (size <= 20)
            return;

        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var center = new Point(ActualWidth / 2, ActualHeight / 2);
        var radius = (size / 2) - 8;
        var ringPen = new Pen(RingBrush, 1);
        ringPen.Freeze();

        dc.DrawEllipse(null, ringPen, center, radius, radius);

        for (var angle = 0; angle < 360; angle += 30)
        {
            var radians = (angle - 90) * Math.PI / 180;
            var inner = angle % 90 == 0 ? radius - 10 : radius - 5;
            var outer = radius - 1;
            var start = new Point(center.X + Math.Cos(radians) * inner, center.Y + Math.Sin(radians) * inner);
            var end = new Point(center.X + Math.Cos(radians) * outer, center.Y + Math.Sin(radians) * outer);
            dc.DrawLine(ringPen, start, end);
        }

        DrawCardinal(dc, center, radius, "N", 0, dpi);
        DrawCardinal(dc, center, radius, "E", 90, dpi);
        DrawCardinal(dc, center, radius, "S", 180, dpi);
        DrawCardinal(dc, center, radius, "W", 270, dpi);

        if (!double.IsNaN(Heading) && !double.IsInfinity(Heading))
        {
            dc.PushTransform(new RotateTransform(Heading, center.X, center.Y));
            var needlePen = new Pen(NeedleBrush, 2.4) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            needlePen.Freeze();
            dc.DrawLine(needlePen, new Point(center.X, center.Y + 4), new Point(center.X, center.Y - radius + 12));

            var tip = new StreamGeometry();
            using (var context = tip.Open())
            {
                context.BeginFigure(new Point(center.X, center.Y - radius + 4), isFilled: true, isClosed: true);
                context.LineTo(new Point(center.X - 4, center.Y - radius + 14), isStroked: false, isSmoothJoin: false);
                context.LineTo(new Point(center.X + 4, center.Y - radius + 14), isStroked: false, isSmoothJoin: false);
            }

            tip.Freeze();
            dc.DrawGeometry(NeedleBrush, null, tip);
            dc.Pop();
        }

        var speedText = double.IsNaN(SpeedMetersPerSecond) || double.IsInfinity(SpeedMetersPerSecond)
            ? "—"
            : $"{SpeedMetersPerSecond * 3.6:0}";

        var value = new FormattedText(
            speedText,
            CultureInfo.InvariantCulture,
            FlowDirection.LeftToRight,
            ValueTypeface,
            18,
            TextBrush,
            dpi);

        var unit = new FormattedText(
            double.IsNaN(SpeedMetersPerSecond) ? "km/h" : "km/h",
            CultureInfo.InvariantCulture,
            FlowDirection.LeftToRight,
            LabelTypeface,
            8,
            TextBrush,
            dpi);

        dc.DrawText(value, new Point(center.X - value.Width / 2, center.Y - 10));
        dc.DrawText(unit, new Point(center.X - unit.Width / 2, center.Y + 9));
    }

    private void DrawCardinal(DrawingContext dc, Point center, double radius, string label, double angle, double dpi)
    {
        var radians = (angle - 90) * Math.PI / 180;
        var point = new Point(center.X + Math.Cos(radians) * (radius - 24), center.Y + Math.Sin(radians) * (radius - 24));
        var text = new FormattedText(label, CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
            LabelTypeface, 9, TextBrush, dpi);

        dc.DrawText(text, new Point(point.X - text.Width / 2, point.Y - text.Height / 2));
    }

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}
