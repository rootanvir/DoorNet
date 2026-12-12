using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows.Media;
using DoorNet.App.Platform;
using DoorNet.Capture;

namespace DoorNet.App.ViewModels;

/// <summary>One category checkbox in the website blocker card.</summary>
public sealed class BlockerCategoryRow : ObservableObject, IRuleToggle
{
    private readonly Action<BlockerCategoryRow> _changed;
    private bool _isSelected;

    public BlockerCategoryRow(BlockerCategory category, bool isSelected, Action<BlockerCategoryRow> changed)
    {
        Id = category.Id;
        Title = category.Title;
        Detail = category.Detail;
        _isSelected = isSelected;
        _changed = changed;
    }

    public string Id { get; }
    public string Title { get; }
    public string Detail { get; }

    public string RuleName => Title;
    public string RuleDetail => Detail;
    public string RuleGroup => "Blocklist";

    public bool RuleIsEnabled
    {
        get => IsSelected;
        set => IsSelected = value;
    }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (!SetProperty(ref _isSelected, value))
                return;

            OnPropertyChanged(nameof(RuleIsEnabled));
            _changed(this);
        }
    }
}

/// <summary>
/// Toggle for the system-wide website blocker. It edits a clearly marked section of the
/// Windows hosts file, so it needs administrator rights and is independent of the per-app
/// firewall rules.
/// </summary>
public sealed partial class MainViewModel
{
    private bool _isWebsiteBlockerBusy;
    private bool _isWebsiteBlockerEnabled;
    private bool _syncingBlockerCategories;
    private bool _websiteBlockerReapply;
    private string _newBlockerAllowedDomain = string.Empty;
    private string _websiteBlockerStatusText = "Off";
    private string _websiteBlockerCountText = "0 domains";
    private string _websiteBlockerUpdatedText = "—";
    private string _websiteBlockerNote =
        "Pick the categories to block, then turn the blocker on. Administrator rights are required.";
    private Brush _websiteBlockerBrush = UnavailableBrush;

    public RelayCommand ToggleWebsiteBlockerCommand { get; private set; } = null!;
    public RelayCommand RefreshWebsiteBlockerCommand { get; private set; } = null!;
    public RelayCommand OpenWebsiteBlockerSourceCommand { get; private set; } = null!;
    public RelayCommand AddBlockerAllowedDomainCommand { get; private set; } = null!;
    public RelayCommand<object?> RemoveBlockerAllowedDomainCommand { get; private set; } = null!;

    public ObservableCollection<BlockerCategoryRow> BlockerCategories { get; } = [];

    /// <summary>Domains the user exempted; they are never written to the hosts file.</summary>
    public ObservableCollection<string> BlockerAllowedDomains { get; } = [];

    public string NewBlockerAllowedDomain
    {
        get => _newBlockerAllowedDomain;
        set => SetProperty(ref _newBlockerAllowedDomain, value);
    }

    public bool HasBlockerAllowedDomains => BlockerAllowedDomains.Count > 0;

    public bool IsWebsiteBlockerBusy
    {
        get => _isWebsiteBlockerBusy;
        private set
        {
            if (!SetProperty(ref _isWebsiteBlockerBusy, value))
                return;

            OnPropertyChanged(nameof(WebsiteBlockerToggleText));
            OnPropertyChanged(nameof(WebsiteBlockerToggleEnabled));
            OnPropertyChanged(nameof(WebsiteBlockerCanEdit));
            OnPropertyChanged(nameof(WebsiteBlockerRefreshEnabled));
        }
    }

    public bool IsWebsiteBlockerEnabled
    {
        get => _isWebsiteBlockerEnabled;
        private set
        {
            if (!SetProperty(ref _isWebsiteBlockerEnabled, value))
                return;

            OnPropertyChanged(nameof(WebsiteBlockerToggleText));
        }
    }

    public string WebsiteBlockerStatusText { get => _websiteBlockerStatusText; private set => SetProperty(ref _websiteBlockerStatusText, value); }
    public string WebsiteBlockerCountText { get => _websiteBlockerCountText; private set => SetProperty(ref _websiteBlockerCountText, value); }
    public string WebsiteBlockerUpdatedText { get => _websiteBlockerUpdatedText; private set => SetProperty(ref _websiteBlockerUpdatedText, value); }
    public string WebsiteBlockerNote { get => _websiteBlockerNote; private set => SetProperty(ref _websiteBlockerNote, value); }
    public Brush WebsiteBlockerBrush { get => _websiteBlockerBrush; private set => SetProperty(ref _websiteBlockerBrush, value); }

    public string WebsiteBlockerToggleText => IsWebsiteBlockerEnabled ? "Turn off blocker" : "Turn on blocker";
    public bool WebsiteBlockerToggleEnabled => !IsWebsiteBlockerBusy && BlockerCategories.Any(row => row.IsSelected);

    /// <summary>Checkboxes stay usable even with nothing selected, otherwise the card dead-ends.</summary>
    public bool WebsiteBlockerCanEdit => !IsWebsiteBlockerBusy;

    public bool WebsiteBlockerRefreshEnabled => !IsWebsiteBlockerBusy && IsWebsiteBlockerEnabled;
    public bool WebsiteBlockerRequiresElevation => !WebsiteBlocker.IsElevated;
    public string WebsiteBlockerCategoriesText =>
        BlockerCategories.Count(row => row.IsSelected) is var count and > 0
            ? $"{count} of {BlockerCategories.Count} selected"
            : "Nothing selected";

    private void InitializeWebsiteBlocker()
    {
        ToggleWebsiteBlockerCommand = new RelayCommand(() => _ = ToggleWebsiteBlockerAsync());
        RefreshWebsiteBlockerCommand = new RelayCommand(() => _ = RefreshWebsiteBlockerAsync());
        OpenWebsiteBlockerSourceCommand = new RelayCommand(OpenWebsiteBlockerSource);
        AddBlockerAllowedDomainCommand = new RelayCommand(AddBlockerAllowedDomain);
        RemoveBlockerAllowedDomainCommand = new RelayCommand<object?>(RemoveBlockerAllowedDomain);

        var settings = SettingsStore.Load();
        var status = WebsiteBlocker.GetStatus();

        // The hosts file wins when it already has a section; settings only fill the gap.
        var selected = WebsiteBlocker.NormalizeCategories(
            status.IsEnabled && status.Categories.Count > 0 ? status.Categories : settings.BlockerCategories);

        _syncingBlockerCategories = true;
        foreach (var category in WebsiteBlocker.Categories)
        {
            BlockerCategories.Add(new BlockerCategoryRow(
                category,
                selected.Contains(category.Id, StringComparer.OrdinalIgnoreCase),
                OnBlockerCategoryChanged));
        }

        _syncingBlockerCategories = false;

        foreach (var domain in settings.BlockerAllowedDomains)
            BlockerAllowedDomains.Add(domain);

        OnPropertyChanged(nameof(HasBlockerAllowedDomains));
        ApplyWebsiteBlockerStatus(status);
    }

    private void AddBlockerAllowedDomain()
    {
        var domain = WebsiteBlocker.NormalizeDomain(NewBlockerAllowedDomain);
        if (domain is null)
        {
            WebsiteBlockerNote = "Enter a domain such as example.com to exempt it from the blocklists.";
            return;
        }

        NewBlockerAllowedDomain = string.Empty;

        if (BlockerAllowedDomains.Contains(domain, StringComparer.OrdinalIgnoreCase))
            return;

        BlockerAllowedDomains.Add(domain);
        OnPropertyChanged(nameof(HasBlockerAllowedDomains));
        SaveBlockerAllowedDomains();

        WebsiteBlockerNote = IsWebsiteBlockerEnabled
            ? $"Allowing {domain}; re-applying the blocklist…"
            : $"{domain} will be exempt when the blocker is on.";

        if (IsWebsiteBlockerEnabled)
            _ = ApplyWebsiteBlockerAsync(true);
    }

    private void RemoveBlockerAllowedDomain(object? parameter)
    {
        var domain = parameter as string;
        if (string.IsNullOrEmpty(domain) || !BlockerAllowedDomains.Remove(domain))
            return;

        OnPropertyChanged(nameof(HasBlockerAllowedDomains));
        SaveBlockerAllowedDomains();

        if (IsWebsiteBlockerEnabled)
            _ = ApplyWebsiteBlockerAsync(true);
    }

    private void SaveBlockerAllowedDomains()
    {
        var settings = SettingsStore.Load();
        settings.BlockerAllowedDomains = BlockerAllowedDomains.ToList();
        SettingsStore.Save(settings);
    }

    private void OnBlockerCategoryChanged(BlockerCategoryRow row)
    {
        if (_syncingBlockerCategories)
            return;

        // Never let the list become empty: that used to leave the card with nothing selected,
        // which greyed out the toggle too and looked like every option had vanished.
        if (!BlockerCategories.Any(option => option.IsSelected))
        {
            WebsiteBlockerNote = "Keep at least one category selected. Use \"Turn off blocker\" to stop blocking.";

            // Put the tick back after the checkbox has finished pushing the click through,
            // otherwise the binding overwrites the value we set here.
            void Restore()
            {
                _syncingBlockerCategories = true;
                row.IsSelected = true;
                _syncingBlockerCategories = false;

                OnPropertyChanged(nameof(WebsiteBlockerToggleEnabled));
                OnPropertyChanged(nameof(WebsiteBlockerCategoriesText));
            }

            if (System.Windows.Application.Current?.Dispatcher is { } dispatcher)
                dispatcher.BeginInvoke(new Action(Restore), System.Windows.Threading.DispatcherPriority.Background);
            else
                Restore();

            return;
        }

        SaveBlockerCategories();
        OnPropertyChanged(nameof(WebsiteBlockerToggleEnabled));
        OnPropertyChanged(nameof(WebsiteBlockerCategoriesText));

        if (IsWebsiteBlockerBusy)
        {
            // Apply again once the running change finishes so no click is dropped.
            _websiteBlockerReapply = true;
            return;
        }

        // Applying immediately keeps what the UI shows and what the hosts file holds in step.
        if (IsWebsiteBlockerEnabled)
            _ = ApplyWebsiteBlockerAsync(true);
    }

    private async Task ToggleWebsiteBlockerAsync()
    {
        if (IsWebsiteBlockerBusy)
            return;

        if (!WebsiteBlocker.IsElevated)
        {
            WebsiteBlockerNote = "Administrator rights are required. Close DoorNet, run it elevated, then turn the blocker on.";
            OnPropertyChanged(nameof(IsWebsiteBlockerEnabled));
            return;
        }

        await ApplyWebsiteBlockerAsync(!IsWebsiteBlockerEnabled);
    }

    private async Task RefreshWebsiteBlockerAsync()
    {
        if (IsWebsiteBlockerBusy || !IsWebsiteBlockerEnabled)
            return;

        // Explicit refresh: download the lists again instead of reusing the cache.
        await ApplyWebsiteBlockerAsync(true, refresh: true);
    }

    private async Task ApplyWebsiteBlockerAsync(bool enabled, bool refresh = false)
    {
        IsWebsiteBlockerBusy = true;
        var progress = new Progress<string>(message => WebsiteBlockerNote = message);
        var categories = BlockerCategories.Where(row => row.IsSelected).Select(row => row.Id).ToArray();
        var allowed = BlockerAllowedDomains.ToArray();

        try
        {
            var status = await Task.Run(() => WebsiteBlocker.SetEnabledAsync(enabled, categories, refresh, allowed, progress))
                .ConfigureAwait(true);

            ApplyWebsiteBlockerStatus(status);
        }
        catch (Exception ex)
        {
            WebsiteBlockerNote = $"Website blocker failed: {ex.Message}";
        }
        finally
        {
            IsWebsiteBlockerBusy = false;
            OnPropertyChanged(nameof(IsWebsiteBlockerEnabled));
            OnPropertyChanged(nameof(WebsiteBlockerRefreshEnabled));

            if (_websiteBlockerReapply)
            {
                _websiteBlockerReapply = false;
                if (IsWebsiteBlockerEnabled && BlockerCategories.Any(row => row.IsSelected))
                    _ = ApplyWebsiteBlockerAsync(true);
            }
        }
    }

    private void ApplyWebsiteBlockerStatus(BlockerStatus status)
    {
        IsWebsiteBlockerEnabled = status.IsEnabled;
        RebuildRuleToggles();
        RefreshBlockedDomains();
        WebsiteBlockerStatusText = status.IsEnabled ? "On" : "Off";
        WebsiteBlockerCountText = status.DomainCount > 0
            ? $"{status.DomainCount:N0} domains"
            : "0 domains";
        WebsiteBlockerUpdatedText = status.Updated is { } updated
            ? updated.ToLocalTime().ToString("dd MMM yyyy HH:mm")
            : "—";
        WebsiteBlockerBrush = status.IsEnabled ? AvailableBrush : UnavailableBrush;

        var note = status.Note
            ?? (status.IsEnabled
                ? $"Blocking {DescribeSelectedCategories()}."
                : "Turn it on to add the selected lists to the Windows hosts file.");

        if (!WebsiteBlocker.IsElevated)
            note += " Restart DoorNet elevated to change it.";

        WebsiteBlockerNote = note;
        OnPropertyChanged(nameof(WebsiteBlockerRefreshEnabled));
        OnPropertyChanged(nameof(WebsiteBlockerCategoriesText));
    }

    private string DescribeSelectedCategories() =>
        string.Join(", ", BlockerCategories.Where(row => row.IsSelected).Select(row => row.Title));

    private void SaveBlockerCategories()
    {
        var settings = SettingsStore.Load();
        settings.BlockerCategories = BlockerCategories
            .Where(row => row.IsSelected)
            .Select(row => row.Id)
            .ToList();

        SettingsStore.Save(settings);
    }

    private static void OpenWebsiteBlockerSource()
    {
        try
        {
            Process.Start(new ProcessStartInfo("https://github.com/StevenBlack/hosts") { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
        }
    }
}
