using OpenWaf.Domain.Engine;
using OpenWaf.Domain.Policy;
using OpenWaf.Domain.Security;

namespace OpenWaf.Tests.Unit;

/// <summary>
/// Where the request-rule pillar sits in the order, and what it does not get to
/// change. The order is a documented property of this engine (OPEN-2), so a new
/// pillar is only safe once its precedence is pinned: a rule that outranked the
/// allowlist would break the operator's exemption, and an observe rule that
/// stopped the order would turn "watch this" into "let this through".
/// </summary>
public sealed class RequestRuleDecisionTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

    private static RequestRule Rule(long id, string pattern, RequestRuleAction action,
        DateTimeOffset? expires = null) => new()
    {
        Id = id, Pattern = pattern, Action = action, ExpiresAt = expires, CreatedAt = Now.AddHours(-2)
    };

    private static EdgeSnapshot Snapshot(
        EdgePolicy policy,
        IReadOnlyList<RequestRule>? rules = null,
        IReadOnlyList<AllowEntry>? allow = null,
        IReadOnlyDictionary<string, BlockEntry>? bans = null) => new()
    {
        GeneratedAt = Now,
        Policy = policy,
        RequestRules = rules ?? [],
        AllowEntries = allow ?? [],
        EngineBans = bans ?? new Dictionary<string, BlockEntry>()
    };

    [Fact]
    public void A_block_rule_refuses_the_request_and_names_the_rule_that_did_it()
    {
        var d = DecisionEngine.Decide(
            Snapshot(EdgePolicy.Default, [Rule(7, "/.env*", RequestRuleAction.Block)]),
            "203.0.113.9", "/.env.local", Now);

        Assert.Equal(EdgeVerdict.BlockRule, d.Verdict);
        Assert.True(d.IsBlocked);
        Assert.Equal(403, d.StatusCode);
        Assert.Equal("rule_7", d.Reason);
        Assert.Equal("/.env*", d.RulePattern);
    }

    [Fact]
    public void A_block_rule_fires_in_Observe_mode_because_the_mode_switches_off_the_edge_not_the_operator()
    {
        var d = DecisionEngine.Decide(
            Snapshot(new EdgePolicy { Mode = EnforcementMode.Observe },
                [Rule(1, "/wp-login.php", RequestRuleAction.Block)]),
            "203.0.113.9", "/wp-login.php", Now);
        Assert.Equal(EdgeVerdict.BlockRule, d.Verdict);
    }

    [Fact]
    public void An_observe_rule_passes_and_says_that_it_matched()
    {
        var d = DecisionEngine.Decide(
            Snapshot(EdgePolicy.Default, [Rule(3, "/xmlrpc.php", RequestRuleAction.Observe)]),
            "203.0.113.9", "/xmlrpc.php", Now);

        Assert.Equal(EdgeVerdict.PassRuleObserved, d.Verdict);
        Assert.False(d.IsBlocked);
        Assert.Equal("rule_3", d.Reason);
    }

    [Fact]
    public void An_observe_rule_is_not_an_exemption_for_a_source_the_engine_has_banned()
    {
        var ban = new BlockEntry
        {
            SourceKey = "203.0.113.9", Source = BlockSource.Engine, CreatedAt = Now.AddMinutes(-1),
            ExpiresAt = Now.AddMinutes(30), Reason = "10 consecutive refusals"
        };
        var d = DecisionEngine.Decide(
            Snapshot(new EdgePolicy { Mode = EnforcementMode.Enforce },
                [Rule(3, "/xmlrpc.php", RequestRuleAction.Observe)], null,
                new Dictionary<string, BlockEntry> { ["203.0.113.9"] = ban }),
            "203.0.113.9", "/xmlrpc.php", Now);

        // The rule matched, and the ban still answers. Watching never lets
        // anybody through.
        Assert.Equal(EdgeVerdict.BlockEngine, d.Verdict);
    }

    [Fact]
    public void The_allowlist_outranks_a_block_rule_because_an_exemption_has_to_be_one()
    {
        var d = DecisionEngine.Decide(
            Snapshot(EdgePolicy.Default,
                [Rule(9, "/*", RequestRuleAction.Block)],
                [new AllowEntry { Id = 1, Match = "203.0.113.0/24", Note = "office" }]),
            "203.0.113.9", "/.env", Now);
        Assert.Equal(EdgeVerdict.PassAllowlisted, d.Verdict);
    }

    [Fact]
    public void An_always_pass_prefix_outranks_a_block_rule_so_the_page_that_removes_rules_still_loads()
    {
        var d = DecisionEngine.Decide(
            Snapshot(EdgePolicy.Default, [Rule(9, "/admin-api/*", RequestRuleAction.Block)]),
            "203.0.113.9", "/admin-api/rules", Now);
        Assert.Equal(EdgeVerdict.PassBypassed, d.Verdict);
    }

    [Fact]
    public void An_expired_rule_matches_nothing()
    {
        var d = DecisionEngine.Decide(
            Snapshot(EdgePolicy.Default, [Rule(4, "/.env*", RequestRuleAction.Block, Now.AddMinutes(-1))]),
            "203.0.113.9", "/.env", Now);
        Assert.Equal(EdgeVerdict.Pass, d.Verdict);
    }

    [Fact]
    public void The_first_live_rule_in_the_listing_wins()
    {
        var d = DecisionEngine.Decide(
            Snapshot(EdgePolicy.Default,
            [
                Rule(1, "/api*", RequestRuleAction.Observe),
                Rule(2, "/api/secret", RequestRuleAction.Block)
            ]),
            "203.0.113.9", "/api/secret", Now);
        Assert.Equal(EdgeVerdict.PassRuleObserved, d.Verdict);
        Assert.Equal("rule_1", d.Reason);
    }

    [Fact]
    public void A_rule_judges_the_request_even_when_the_address_cannot_be_resolved()
    {
        // The pillar is about the path, so an edge behind a misconfigured proxy
        // still refuses /.env. What it cannot do is name the source.
        var d = DecisionEngine.Decide(
            Snapshot(EdgePolicy.Default, [Rule(11, "/.env*", RequestRuleAction.Block)]),
            null, "/.env", Now);

        Assert.Equal(EdgeVerdict.BlockRule, d.Verdict);
        Assert.Null(d.SourceKey);
    }

    [Fact]
    public void No_rule_matching_leaves_the_answer_exactly_as_it_was()
    {
        var d = DecisionEngine.Decide(
            Snapshot(EdgePolicy.Default, [Rule(1, "/.env*", RequestRuleAction.Block)]),
            "203.0.113.9", "/index.html", Now);
        Assert.Equal(EdgeVerdict.Pass, d.Verdict);
        Assert.Null(d.RulePattern);
    }
}
