using DoorNet.Capture;

namespace DoorNet.Core.Tests;

/// <summary>
/// Exercises the hosts-file section editor against a scratch file, so the shared
/// System32 hosts file is never touched by a test run.
/// </summary>
public sealed class WebsiteBlockerHostsTests : IDisposable
{
    private readonly string _hosts = Path.Combine(
        Path.GetTempPath(),
        $"doornet-hosts-{Guid.NewGuid():N}");

    public WebsiteBlockerHostsTests()
    {
        WebsiteBlocker.UseHostsPathForTests(_hosts);
        WebsiteBlocker.RetryDelay = _ => 0;
    }

    public void Dispose()
    {
        WebsiteBlocker.UseHostsPathForTests(null);
        WebsiteBlocker.RetryDelay = attempt => Math.Min(1000, 60 * attempt);
        foreach (var path in new[] { _hosts, _hosts + ".backup", _hosts + ".doornet.tmp" })
        {
            if (File.Exists(path))
                File.Delete(path);
        }
    }

    private static readonly string[] Domains = ["example.com", "www.example.com"];
    private static readonly string[] Categories = ["porn", "gambling"];

    [Fact]
    public void WritingSection_AddsMarkersCategoriesAndSinkholeEntries()
    {
        File.WriteAllLines(_hosts, ["# Copyright (c) 1993-2009 Microsoft Corp.", "127.0.0.1 localhost"]);

        var changed = WebsiteBlocker.WriteSection(Domains, Categories);

        Assert.True(changed);
        var text = File.ReadAllText(_hosts);
        Assert.Contains("127.0.0.1 localhost", text);
        Assert.Contains("# >>> DoorNet website blocklist >>> 2 domains", text);
        Assert.Contains("# categories: porn, gambling", text);
        Assert.Contains("0.0.0.0 example.com", text);
        Assert.Contains("0.0.0.0 www.example.com", text);
        Assert.EndsWith("# <<< DoorNet website blocklist <<<", text.TrimEnd());
    }

    [Fact]
    public void WritingSection_KeepsUserEntriesAndOriginalOrder()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost", "10.0.0.5 nas.local"]);

        WebsiteBlocker.WriteSection(Domains, Categories);

        var lines = File.ReadAllLines(_hosts);
        Assert.Equal("127.0.0.1 localhost", lines[0]);
        Assert.Equal("10.0.0.5 nas.local", lines[1]);
        Assert.Equal(string.Empty, lines[2]);
    }

    [Fact]
    public void WritingSectionTwice_SecondCallReportsNoChangeAndLeavesFileAlone()
    {
        WebsiteBlocker.WriteSection(Domains, Categories);
        var firstWrite = File.GetLastWriteTimeUtc(_hosts);
        var firstContent = File.ReadAllText(_hosts);

        Thread.Sleep(20);
        var changedAgain = WebsiteBlocker.WriteSection(Domains, Categories);

        Assert.False(changedAgain);
        Assert.Equal(firstContent, File.ReadAllText(_hosts));
        Assert.Equal(firstWrite, File.GetLastWriteTimeUtc(_hosts));
    }

    [Fact]
    public void WritingSection_WithChangedDomains_RewritesInPlace()
    {
        WebsiteBlocker.WriteSection(Domains, Categories);

        var changed = WebsiteBlocker.WriteSection(["example.com", "example.org"], Categories);

        Assert.True(changed);
        var text = File.ReadAllText(_hosts);
        Assert.Contains("0.0.0.0 example.org", text);
        Assert.DoesNotContain("www.example.com", text);
        Assert.Equal(2, text.Split("# >>> DoorNet website blocklist >>>").Length);
    }

    [Fact]
    public void WritingSection_WithDifferentCategories_RewritesTheSection()
    {
        WebsiteBlocker.WriteSection(Domains, ["porn"]);

        var changed = WebsiteBlocker.WriteSection(Domains, ["porn", "social"]);

        Assert.True(changed);
        Assert.Contains("# categories: porn, social", File.ReadAllText(_hosts));
    }

    [Fact]
    public void WritingSection_ReplacesTheOldAdultOnlySection()
    {
        // What the previous release left behind.
        File.WriteAllLines(_hosts, [
            "127.0.0.1 localhost",
            string.Empty,
            "# >>> DoorNet adult blocklist >>> 76,815 domains",
            "0.0.0.0 old.example.com",
            "# <<< DoorNet adult blocklist <<<"
        ]);

        var changed = WebsiteBlocker.WriteSection(Domains, Categories);

        Assert.True(changed);
        var text = File.ReadAllText(_hosts);
        Assert.DoesNotContain("DoorNet adult blocklist", text);
        Assert.DoesNotContain("old.example.com", text);
        Assert.Equal(1, text.Split("DoorNet website blocklist >>>").Length - 1);
        Assert.Contains("127.0.0.1 localhost", text);
    }

    [Fact]
    public void RemoveSection_LeavesUserEntriesBehind()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost", "10.0.0.5 nas.local"]);
        WebsiteBlocker.WriteSection(Domains, Categories);

        var removed = WebsiteBlocker.RemoveSection();

        Assert.True(removed);
        Assert.Equal(new[] { "127.0.0.1 localhost", "10.0.0.5 nas.local" }, File.ReadAllLines(_hosts));
        Assert.DoesNotContain("DoorNet website blocklist", File.ReadAllText(_hosts));
    }

    [Fact]
    public void RemoveSection_WhenAbsent_ReportsNoChangeAndDoesNotRewrite()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost"]);
        var modified = File.GetLastWriteTimeUtc(_hosts);

        Thread.Sleep(20);
        var removed = WebsiteBlocker.RemoveSection();

        Assert.False(removed);
        Assert.Equal(modified, File.GetLastWriteTimeUtc(_hosts));
        Assert.Equal(new[] { "127.0.0.1 localhost" }, File.ReadAllLines(_hosts));
    }

    [Fact]
    public void GetStatus_ReportsEnabledStateCategoriesAndDomainCount()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost"]);
        WebsiteBlocker.WriteSection(Domains, Categories);

        var status = WebsiteBlocker.GetStatus();

        Assert.True(status.IsEnabled);
        Assert.Equal(2, status.DomainCount);
        Assert.Equal(Categories, status.Categories);
    }

    [Fact]
    public void GetStatus_ForTheOldAdultSection_ReportsAdultCategory()
    {
        File.WriteAllLines(_hosts, [
            "# >>> DoorNet adult blocklist >>> 1 domains",
            "0.0.0.0 old.example.com",
            "# <<< DoorNet adult blocklist <<<"
        ]);

        var status = WebsiteBlocker.GetStatus();

        Assert.True(status.IsEnabled);
        Assert.Equal(1, status.DomainCount);
        Assert.Equal(new[] { "porn" }, status.Categories);
    }

    [Fact]
    public void GetStatus_WhenSectionMissing_ReportsDisabled()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost"]);

        var status = WebsiteBlocker.GetStatus();

        Assert.False(status.IsEnabled);
        Assert.Equal(0, status.DomainCount);
        Assert.Empty(status.Categories);
    }

    [Fact]
    public void NormalizeCategories_DropsUnknownIdsAndFallsBackToTheDefault()
    {
        Assert.Equal(new[] { "porn", "social" }, WebsiteBlocker.NormalizeCategories(["social", "porn"]));
        Assert.Equal(new[] { WebsiteBlocker.DefaultCategory }, WebsiteBlocker.NormalizeCategories(["nonsense"]));
        Assert.Equal(new[] { WebsiteBlocker.DefaultCategory }, WebsiteBlocker.NormalizeCategories([]));
        Assert.Equal(new[] { WebsiteBlocker.DefaultCategory }, WebsiteBlocker.NormalizeCategories(null));
    }

    [Fact]
    public void WriteSection_WritesUtf8WithoutBomAndNoTempFileLeftBehind()
    {
        WebsiteBlocker.WriteSection(Domains, Categories);

        var bytes = File.ReadAllBytes(_hosts);
        Assert.NotEqual(0xEF, bytes[0]);
        Assert.False(File.Exists(_hosts + ".doornet.tmp"));
    }

    [Fact]
    public void WriteSection_CreatesFileWhenHostsIsMissing()
    {
        var changed = WebsiteBlocker.WriteSection(Domains, Categories);

        Assert.True(changed);
        Assert.True(File.Exists(_hosts));
        Assert.Contains("0.0.0.0 example.com", File.ReadAllText(_hosts));
    }

    [Fact]
    public void WriteSection_RemovesStaleStagedCopy()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost"]);
        File.WriteAllText(_hosts + ".doornet.tmp", "leftover from an interrupted run");

        WebsiteBlocker.WriteSection(Domains, Categories);

        Assert.False(File.Exists(_hosts + ".doornet.tmp"));
    }

    [Fact]
    public void WriteSection_StillAppliesChangeWhenTheStagedCopyCannotBeMade()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost"]);

        // A directory on the staging path makes the atomic swap impossible, which is what a
        // locked etc folder looks like; the in-place rewrite has to take over.
        Directory.CreateDirectory(_hosts + ".doornet.tmp");
        try
        {
            var changed = WebsiteBlocker.WriteSection(Domains, Categories);

            Assert.True(changed);
            var text = File.ReadAllText(_hosts);
            Assert.Contains("127.0.0.1 localhost", text);
            Assert.Contains("0.0.0.0 example.com", text);
        }
        finally
        {
            Directory.Delete(_hosts + ".doornet.tmp");
        }
    }

    [Fact]
    public void WriteSection_WhenAnotherProcessHoldsTheFileWithoutDeleteSharing_StillApplies()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost"]);

        // This is exactly how antivirus holds the hosts file after a write: a read handle
        // that shares read/write but not delete. Renaming over it fails; writing does not.
        using var holder = new FileStream(_hosts, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);

        var changed = WebsiteBlocker.WriteSection(Domains, Categories);

        Assert.True(changed);
        Assert.Contains("0.0.0.0 example.com", File.ReadAllText(_hosts));
    }

    [Theory]
    [InlineData("example.com", "example.com", true)]
    [InlineData("www.example.com", "example.com", true)]
    [InlineData("a.b.example.com", "example.com", true)]
    [InlineData("notexample.com", "example.com", false)]
    [InlineData("example.com.evil.net", "example.com", false)]
    [InlineData("EXAMPLE.com", "example.com", true)]
    public void IsAllowed_MatchesTheDomainAndItsSubdomainsOnly(string domain, string allowed, bool expected)
    {
        Assert.Equal(expected, WebsiteBlocker.IsAllowed(domain, [allowed]));
    }

    [Theory]
    [InlineData("https://Example.com/some/path?q=1", "example.com")]
    [InlineData("example.com:8080", "example.com")]
    [InlineData("  Example.COM.  ", "example.com")]
    [InlineData("*.example.com", "example.com")]
    [InlineData("user@example.com", "example.com")]
    [InlineData("localhost", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void NormalizeDomain_ReducesInputToABareDomain(string? input, string? expected)
    {
        Assert.Equal(expected, WebsiteBlocker.NormalizeDomain(input));
    }

    [Fact]
    public void WriteSection_KeepsOneBackupOfThePreExistingFile()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost"]);

        WebsiteBlocker.WriteSection(Domains, Categories);
        WebsiteBlocker.WriteSection(["example.org"], Categories);

        Assert.Equal(new[] { "127.0.0.1 localhost" }, File.ReadAllLines(_hosts + ".backup"));
    }

    [Fact]
    public void GetBlockedDomains_ReturnsOnlyTheBlockedSection()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost", "10.0.0.5 nas.local"]);
        WebsiteBlocker.WriteSection(Domains, Categories);

        var blocked = WebsiteBlocker.GetBlockedDomains();

        Assert.Contains("example.com", blocked);
        Assert.Contains("www.example.com", blocked);
        Assert.DoesNotContain("localhost", blocked);
        Assert.DoesNotContain("nas.local", blocked);
    }

    [Fact]
    public void GetBlockedDomains_IsEmptyWhenTheBlockerIsOff()
    {
        File.WriteAllLines(_hosts, ["127.0.0.1 localhost"]);

        Assert.Empty(WebsiteBlocker.GetBlockedDomains());
    }
}
