using OpenWaf.Infrastructure.Persistence;

namespace OpenWaf.Tests.Unit;

/// <summary>
/// The snapshot TTL is the bound on how stale an enforced block list may be,
/// which makes it a security setting rather than a tuning knob. The parsing is
/// therefore the gate: a typo has to stop the process, not become a silent
/// thirty seconds.
/// </summary>
public sealed class SnapshotRefreshTtlTests
{
    [Theory]
    [InlineData(null, 30)]
    [InlineData("", 30)]
    [InlineData("   ", 30)]
    [InlineData("5", 5)]
    [InlineData(" 7 ", 7)]
    [InlineData("1", 1)]
    [InlineData("300", 300)]
    public void Unset_means_thirty_and_a_whole_number_means_what_it_says(string? configured, int expected)
        => Assert.Equal(expected, EdgeStateStore.ParseRefreshTtl(configured).TotalSeconds);

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("301")]
    [InlineData("abc")]
    [InlineData("5.5")]
    [InlineData("30s")]
    public void Anything_else_names_the_key_and_refuses_to_start(string configured)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => EdgeStateStore.ParseRefreshTtl(configured));
        Assert.Contains("OpenWaf:State:RefreshTtlSeconds", ex.Message);
        Assert.Contains(configured, ex.Message);
    }
}
