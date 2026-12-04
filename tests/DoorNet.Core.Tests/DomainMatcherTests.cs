using DoorNet.Core.Threats;

namespace DoorNet.Core.Tests;

public sealed class DomainMatcherTests
{
    private static readonly HashSet<string> Domains =
        new(["example.com", "ads.example.net"], StringComparer.OrdinalIgnoreCase);

    [Theory]
    [InlineData("example.com")]
    [InlineData("www.example.com")]
    [InlineData("a.b.example.com")]
    [InlineData("ADS.EXAMPLE.NET")]
    public void MatchesExactHostsAndSubdomains(string host)
    {
        Assert.True(DomainMatcher.Matches(host, Domains));
    }

    [Theory]
    [InlineData("notexample.com")]
    [InlineData("example.com.evil.net")]
    [InlineData("www.example.org")]
    [InlineData("")]
    public void DoesNotMatchLookalikes(string host)
    {
        Assert.False(DomainMatcher.Matches(host, Domains));
    }
}
