using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;

namespace DoorNet.App.ViewModels;

/// <summary>
/// The single switch list shown in Rules. Blocklist categories are included only while the
/// website blocker's main switch is on; security monitors are always included. Both kinds of
/// row implement <see cref="IRuleToggle"/>, so one grouped ItemsControl can render them
/// together with a "Blocklist" group and a "Security monitors" group.
/// </summary>
public sealed partial class MainViewModel
{
    public ObservableCollection<IRuleToggle> RuleToggles { get; } = [];

    public ICollectionView RuleTogglesView { get; private set; } = null!;

    private void InitializeRuleToggles()
    {
        RuleTogglesView = CollectionViewSource.GetDefaultView(RuleToggles);
        RuleTogglesView.GroupDescriptions.Add(
            new PropertyGroupDescription(nameof(IRuleToggle.RuleGroup)));

        RebuildRuleToggles();
    }

    private void RebuildRuleToggles()
    {
        RuleToggles.Clear();

        if (IsWebsiteBlockerEnabled)
        {
            foreach (var category in BlockerCategories)
                RuleToggles.Add(category);
        }

        foreach (var monitor in MonitorFeatures)
            RuleToggles.Add(monitor);
    }
}
