using OpenWaf.Domain.Security;

namespace OpenWaf.Tests.Unit;

/// <summary>
/// Two tokens, two levels (OPEN-62).
///
/// The HTTP layer is covered by the integration tests; what lives here is the
/// part that must be right whatever the transport is: which level a presented
/// token has, which methods count as reads, and which configuration this build
/// refuses to start with. The last one is the interesting pair — a read-only
/// token that is also the admin token is a security promise that is false, and
/// a false promise is worse than no promise, so it is a refusal rather than a
/// warning.
/// </summary>
public sealed class AdminTokenPolicyTests
{
    private const string Full = "full-token-value";
    private const string ReadOnly = "read-only-token-value";

    [Fact]
    public void Each_configured_token_gets_its_own_level()
    {
        Assert.Equal(AdminTokenLevel.Full, AdminTokenPolicy.LevelOf(Full, Full, ReadOnly));
        Assert.Equal(AdminTokenLevel.ReadOnly, AdminTokenPolicy.LevelOf(ReadOnly, Full, ReadOnly));
    }

    [Fact]
    public void A_token_this_edge_does_not_know_has_no_level()
    {
        Assert.Equal(AdminTokenLevel.None, AdminTokenPolicy.LevelOf("guessed", Full, ReadOnly));
        Assert.Equal(AdminTokenLevel.None, AdminTokenPolicy.LevelOf("", Full, ReadOnly));
        Assert.Equal(AdminTokenLevel.None, AdminTokenPolicy.LevelOf("   ", Full, ReadOnly));
        Assert.Equal(AdminTokenLevel.None, AdminTokenPolicy.LevelOf(null, Full, ReadOnly));
    }

    [Fact]
    public void A_read_only_token_that_was_never_configured_authenticates_as_nothing()
    {
        // The feature is off by default, and off has to mean off: a value that
        // happens to be lying around is not a level.
        Assert.Equal(AdminTokenLevel.None, AdminTokenPolicy.LevelOf(ReadOnly, Full, null));
        Assert.Equal(AdminTokenLevel.None, AdminTokenPolicy.LevelOf(ReadOnly, Full, ""));
        Assert.Equal(AdminTokenLevel.None, AdminTokenPolicy.LevelOf(ReadOnly, Full, "  "));
    }

    [Fact]
    public void A_blank_admin_token_grants_nothing_however_hard_it_is_presented()
    {
        // "No token configured" closes the surface rather than opening it
        // unauthenticated, and the level decision must not contradict that.
        Assert.Equal(AdminTokenLevel.None, AdminTokenPolicy.LevelOf("", null, ReadOnly));
        Assert.Equal(AdminTokenLevel.None, AdminTokenPolicy.LevelOf(ReadOnly, null, null));
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("get")]
    [InlineData("HEAD")]
    [InlineData("OPTIONS")]
    public void A_read_is_a_read_whatever_the_casing(string method)
        => Assert.True(AdminTokenPolicy.IsRead(method));

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    [InlineData("TRACE")]
    [InlineData("WHATEVER")]
    [InlineData("")]
    public void Anything_else_is_a_write(string method)
        => Assert.False(AdminTokenPolicy.IsRead(method));

    [Fact]
    public void An_unknown_method_is_a_write()
        => Assert.False(AdminTokenPolicy.IsRead(null));

    [Fact]
    public void No_read_only_token_configured_is_never_a_problem()
    {
        Assert.Null(AdminTokenPolicy.ExplainConfigurationProblem(Full, null));
        Assert.Null(AdminTokenPolicy.ExplainConfigurationProblem(Full, ""));
        Assert.Null(AdminTokenPolicy.ExplainConfigurationProblem(Full, "   "));
        // Including when there is no admin token either: that is today's
        // "the surface is closed" configuration, and it stays startable.
        Assert.Null(AdminTokenPolicy.ExplainConfigurationProblem(null, null));
    }

    [Fact]
    public void A_read_only_token_equal_to_the_admin_token_is_refused_by_name()
    {
        var problem = AdminTokenPolicy.ExplainConfigurationProblem(Full, Full);
        Assert.NotNull(problem);
        Assert.Contains(AdminTokenPolicy.ReadOnlyKey, problem!);
        Assert.Contains(AdminTokenPolicy.FullKey, problem!);
        // The message is written to startup output. It explains the mistake
        // without ever repeating the secret that made it.
        Assert.DoesNotContain(Full, problem!);
    }

    [Fact]
    public void A_read_only_token_differing_only_by_a_trailing_newline_is_the_same_mistake()
    {
        // Tokens come out of env files with a newline on the end. "Different by
        // a newline" is not a difference a security check may rely on, so the
        // comparison trims before deciding the two keys were meant to differ.
        var problem = AdminTokenPolicy.ExplainConfigurationProblem(Full, Full + "\n");
        Assert.NotNull(problem);
        Assert.DoesNotContain(Full, problem!);
    }

    [Fact]
    public void A_read_only_token_with_no_admin_token_is_refused_because_it_could_only_ever_be_answered_404()
    {
        var problem = AdminTokenPolicy.ExplainConfigurationProblem(null, ReadOnly);
        Assert.NotNull(problem);
        Assert.Contains(AdminTokenPolicy.ReadOnlyKey, problem!);
        Assert.Contains(AdminTokenPolicy.FullKey, problem!);
        Assert.DoesNotContain(ReadOnly, problem!);
    }

    [Fact]
    public void Two_different_secrets_are_a_usable_configuration()
        => Assert.Null(AdminTokenPolicy.ExplainConfigurationProblem(Full, ReadOnly));

    [Fact]
    public void The_refusal_a_read_only_token_gets_names_the_key_that_would_grant_the_write()
    {
        Assert.Contains(AdminTokenPolicy.FullKey, AdminTokenPolicy.ReadOnlyRefusal);
        Assert.Contains("read-only", AdminTokenPolicy.ReadOnlyRefusal);
    }
}
