using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;

namespace DoorNet.App.Controls;

/// <summary>
/// Gives plain <see cref="ItemsControl"/> rows the interaction a list row is expected to have:
/// the row highlights under the pointer and stays highlighted after a click. WPF only provides
/// that for item containers, and the dashboard rows are plain template content, so the state
/// lives on the row element itself.
/// </summary>
public static class RowSelection
{
    public static readonly DependencyProperty EnabledProperty = DependencyProperty.RegisterAttached(
        "Enabled", typeof(bool), typeof(RowSelection), new PropertyMetadata(false, OnEnabledChanged));

    public static readonly DependencyProperty IsSelectedProperty = DependencyProperty.RegisterAttached(
        "IsSelected", typeof(bool), typeof(RowSelection), new PropertyMetadata(false));

    /// <summary>The row that was last clicked in this list, so only one stays highlighted.</summary>
    private static readonly DependencyProperty LastSelectedProperty = DependencyProperty.RegisterAttached(
        "LastSelected", typeof(WeakReference), typeof(RowSelection), new PropertyMetadata(null));

    public static void SetEnabled(DependencyObject element, bool value) => element.SetValue(EnabledProperty, value);

    public static bool GetEnabled(DependencyObject element) => (bool)element.GetValue(EnabledProperty);

    public static void SetIsSelected(DependencyObject element, bool value) => element.SetValue(IsSelectedProperty, value);

    public static bool GetIsSelected(DependencyObject element) => (bool)element.GetValue(IsSelectedProperty);

    private static void OnEnabledChanged(DependencyObject element, DependencyPropertyChangedEventArgs e)
    {
        if (element is not ItemsControl list)
            return;

        if (e.NewValue is true)
            list.PreviewMouseLeftButtonDown += OnRowClicked;
        else
            list.PreviewMouseLeftButtonDown -= OnRowClicked;
    }

    private static void OnRowClicked(object sender, MouseButtonEventArgs e)
    {
        if (sender is not ItemsControl list)
            return;

        // Let buttons, check boxes and text boxes inside a row keep their own click.
        if (FindAncestor<ButtonBase>(e.OriginalSource as DependencyObject) is not null
            || FindAncestor<TextBoxBase>(e.OriginalSource as DependencyObject) is not null)
        {
            return;
        }

        if (FindRowElements(e.OriginalSource as DependencyObject, list) is not { Count: > 0 } chain)
            return;

        if (list.GetValue(LastSelectedProperty) is WeakReference previous
            && previous.Target is IReadOnlyList<DependencyObject> old
            && !ReferenceEquals(old[^1], chain[^1]))
        {
            foreach (var element in old)
                SetIsSelected(element, false);
        }

        foreach (var element in chain)
            SetIsSelected(element, true);

        list.SetValue(LastSelectedProperty, new WeakReference(chain));
    }

    /// <summary>
    /// Every element between the clicked leaf and the item container that still carries the
    /// item's data context. The highlight style sits on one of them — which one depends on the
    /// template — so the state is set on the whole chain rather than guessing the row root.
    /// </summary>
    private static List<DependencyObject>? FindRowElements(DependencyObject? source, ItemsControl list)
    {
        var chain = new List<DependencyObject>(8);
        var element = source;

        while (element is not null && !ReferenceEquals(element, list))
        {
            if (element is FrameworkElement candidate
                && candidate.DataContext is not null
                && !ReferenceEquals(candidate.DataContext, list.DataContext))
            {
                chain.Add(element);
            }

            element = GetParent(element);
        }

        return chain.Count == 0 ? null : chain;
    }

    private static T? FindAncestor<T>(DependencyObject? element) where T : DependencyObject
    {
        while (element is not null)
        {
            if (element is T match)
                return match;

            element = GetParent(element);
        }

        return null;
    }

    private static DependencyObject? GetParent(DependencyObject element) =>
        element is FrameworkContentElement content
            ? content.Parent
            : VisualTreeHelper.GetParent(element) ?? LogicalTreeHelper.GetParent(element);
}
