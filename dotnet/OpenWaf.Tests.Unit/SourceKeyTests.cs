using OpenWaf.Domain.Engine;
using OpenWaf.Domain.Policy;

namespace OpenWaf.Tests.Unit;

public sealed class SourceKeyTests
{
    private static readonly EdgePolicy Policy = new();

    [Fact]
    public void Ipv4_is_its_own_source_by_default()
    {
        Assert.Equal("203.0.113.7", SourceKey.For("203.0.113.7", Policy));
    }

    [Fact]
    public void Ipv6_addresses_inside_one_sixty_four_collapse_to_one_source()
    {
        var a = SourceKey.For("2001:db8:1234:5678::1", Policy);
        var b = SourceKey.For("2001:db8:1234:5678:dead:beef:cafe:1", Policy);

        Assert.Equal(a, b);
        Assert.Equal("2001:db8:1234:5678::/64", a);
    }

    [Fact]
    public void Different_ipv6_sixty_fours_stay_different_sources()
    {
        Assert.NotEqual(SourceKey.For("2001:db8:1234:5678::1", Policy),
                        SourceKey.For("2001:db8:1234:5679::1", Policy));
    }

    [Fact]
    public void Ipv4_mapped_ipv6_is_the_same_source_as_the_ipv4()
    {
        Assert.Equal(SourceKey.For("203.0.113.7", Policy), SourceKey.For("::ffff:203.0.113.7", Policy));
    }

    [Fact]
    public void A_wider_ipv6_prefix_groups_more_of_the_allocation()
    {
        var policy = Policy with { Ipv6KeyPrefixLength = 48 };
        Assert.Equal(SourceKey.For("2001:db8:1234:5678::1", policy),
                     SourceKey.For("2001:db8:1234:7777::1", policy));
    }

    [Fact]
    public void Garbage_does_not_become_a_source_key_that_can_be_matched()
    {
        Assert.Equal("invalid:not-an-ip", SourceKey.For("not-an-ip", Policy));
    }

    [Theory]
    [InlineData("198.51.100.24", "198.51.100.0/24", true)]
    [InlineData("198.51.100.24", "198.51.100.24", true)]
    [InlineData("198.51.101.24", "198.51.100.0/24", false)]
    [InlineData("2001:db8:ff00::1", "2001:db8:ff00::/48", true)]
    [InlineData("2001:db8:ff01::1", "2001:db8:ff00::/48", false)]
    [InlineData("::ffff:198.51.100.24", "198.51.100.0/24", true)]
    public void Allowlist_matching(string address, string match, bool expected)
        => Assert.Equal(expected, NetworkMatch.Matches(address, match));

    [Fact]
    public void Masking_zeroes_only_the_host_part()
    {
        Assert.Equal("198.51.100.0", SourceKey.Mask(System.Net.IPAddress.Parse("198.51.100.24"), 24).ToString());
        Assert.Equal("198.51.96.0", SourceKey.Mask(System.Net.IPAddress.Parse("198.51.100.24"), 19).ToString());
    }
}
