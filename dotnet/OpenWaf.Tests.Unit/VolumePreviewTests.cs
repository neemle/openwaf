using OpenWaf.Domain.Engine;
using OpenWaf.Domain.Policy;
using OpenWaf.Domain.Security;

namespace OpenWaf.Tests.Unit;

/// <summary>
/// The volume half of the dry run (OPEN-69). The preview used to answer every
/// pillar and stay silent about the one whose number the operator is choosing, so
/// these tests hold the two things that make the section worth having: it answers
/// with the four different silences kept apart, and it never spends what it reads.
/// </summary>
public sealed class VolumePreviewTests
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 5, 12, 0, 0, TimeSpan.Zero);

    private static EdgePolicy Policy(RateMode mode = RateMode.Enforce, int limit = 2, int windowSeconds = 60) =>
        new() { Rate = mode, RateLimitPerWindow = limit, RateWindow = TimeSpan.FromSeconds(windowSeconds) };

    private static EdgeSnapshot Snapshot(EdgePolicy policy, params RateRule[] rules) =>
        new() { Policy = policy, RateRules = rules, GeneratedAt = T0 };

    private static RateRule Rule(long id, string pattern, int limit, int windowSeconds = 60) =>
        new() { Id = id, Pattern = pattern, LimitPerWindow = limit, WindowSeconds = windowSeconds };

    [Fact]
    public void With_the_pillar_off_the_answer_is_not_counted_rather_than_zero_of_the_limit()
    {
        var rates = new RateTracker();
        var policy = Policy(RateMode.Off);
        var answer = VolumePreview.For(policy, Snapshot(policy, Rule(1, "/login*", 2)), "/login", "a",
            rates, new RateRuleTracker(), T0, true);

        Assert.Equal(VolumePreview.VerdictNotCounted, answer.Verdict);
        Assert.Null(answer.EdgeBudget);
        Assert.Empty(answer.PathBudgets);
        Assert.Contains("nothing is counted", answer.Note);
    }

    [Fact]
    public void A_question_about_the_path_alone_says_a_budget_is_a_claim_about_a_source()
    {
        var policy = Policy();
        var answer = VolumePreview.For(policy, Snapshot(policy, Rule(1, "/login*", 2)), "/login", null,
            new RateTracker(), new RateRuleTracker(), T0, true);

        Assert.Equal(VolumePreview.VerdictNoSource, answer.Verdict);
        Assert.Empty(answer.PathBudgets);
    }

    [Fact]
    public void The_edge_wide_budget_that_is_already_crossed_answers_refused_now_with_the_time_left()
    {
        var rates = new RateTracker();
        var policy = Policy(limit: 2);
        rates.Record("a", policy, T0);
        rates.Record("a", policy, T0.AddSeconds(1));
        rates.Record("a", policy, T0.AddSeconds(2));

        var answer = VolumePreview.For(policy, Snapshot(policy), "/index", "a",
            rates, new RateRuleTracker(), T0.AddSeconds(3), true);

        Assert.Equal(VolumePreview.VerdictRefusedNow, answer.Verdict);
        Assert.NotNull(answer.EdgeBudget);
        Assert.Equal(3, answer.EdgeBudget!.Count);
        Assert.Equal(2, answer.EdgeBudget.LimitPerWindow);
        Assert.True(answer.EdgeBudget.OverBudget);
        Assert.Equal(57, answer.EdgeBudget.SecondsLeft);
        Assert.Contains("edge-wide budget", answer.Note);
    }

    [Fact]
    public void A_path_budget_names_the_path_it_was_written_for_in_the_answer()
    {
        var rules = new RateRuleTracker();
        var policy = Policy(limit: 1000);
        var rule = Rule(7, "/login*", 2);
        rules.Record(rule, "a", T0);
        rules.Record(rule, "a", T0.AddSeconds(1));
        rules.Record(rule, "a", T0.AddSeconds(2));

        var answer = VolumePreview.For(policy, Snapshot(policy, rule), "/login", "a",
            new RateTracker(), rules, T0.AddSeconds(3), true);

        Assert.Equal(VolumePreview.VerdictRefusedNow, answer.Verdict);
        // The edge-wide budget is not the one crossed, and the note says which is.
        Assert.Null(answer.EdgeBudget);
        var seen = Assert.Single(answer.PathBudgets);
        Assert.Equal(7, seen.Id);
        Assert.Equal("/login*", seen.Pattern);
        Assert.True(seen.Counted);
        Assert.Equal(3, seen.Count);
        Assert.True(seen.OverBudget);
        Assert.Contains("/login*", answer.Note);
    }

    [Fact]
    public void An_observe_budget_that_is_crossed_says_so_without_promising_a_refusal()
    {
        var rules = new RateRuleTracker();
        var policy = Policy(RateMode.Observe, limit: 1000);
        var rule = Rule(1, "/login*", 2);
        for (var i = 0; i < 3; i++) rules.Record(rule, "a", T0.AddSeconds(i));

        var answer = VolumePreview.For(policy, Snapshot(policy, rule), "/login", "a",
            new RateTracker(), rules, T0.AddSeconds(3), true);

        // "Over budget" and "would be refused" are two answers, and the mode is
        // what separates them. Collapsing them is how an observe budget becomes a
        // surprise the day someone switches it on.
        Assert.Equal(VolumePreview.VerdictOverBudgetNotEnforced, answer.Verdict);
        Assert.Contains("Observe mode enforces nothing", answer.Note);
    }

    [Fact]
    public void Only_the_budgets_whose_pattern_matches_the_asked_path_are_answered()
    {
        var policy = Policy(limit: 1000);
        var answer = VolumePreview.For(policy,
            Snapshot(policy, Rule(1, "/login*", 2), Rule(2, "/api/*", 5)), "/login", "a",
            new RateTracker(), new RateRuleTracker(), T0, true);

        var seen = Assert.Single(answer.PathBudgets);
        Assert.Equal("/login*", seen.Pattern);
        Assert.Equal(VolumePreview.VerdictWouldBeCounted, answer.Verdict);
    }

    [Fact]
    public void A_budget_in_force_for_the_path_with_nothing_counted_yet_is_not_a_zero()
    {
        var policy = Policy(limit: 1000);
        var answer = VolumePreview.For(policy, Snapshot(policy, Rule(1, "/login*", 2)), "/login", "a",
            new RateTracker(), new RateRuleTracker(), T0, true);

        var seen = Assert.Single(answer.PathBudgets);
        Assert.False(seen.Counted);
        Assert.Null(seen.Count);
        Assert.False(seen.OverBudget);
    }

    [Fact]
    public void A_request_an_earlier_pillar_answers_never_reaches_the_counter()
    {
        var rates = new RateTracker();
        var policy = Policy(limit: 2);
        rates.Record("a", policy, T0);
        rates.Record("a", policy, T0.AddSeconds(1));
        rates.Record("a", policy, T0.AddSeconds(2));

        var answer = VolumePreview.For(policy, Snapshot(policy), "/index", "a",
            rates, new RateRuleTracker(), T0.AddSeconds(3), reached: false);

        Assert.False(answer.Reached);
        Assert.Contains("an earlier pillar answers this request", answer.Note);
    }

    [Fact]
    public void Asking_the_preview_does_not_spend_the_budget_it_is_asking_about()
    {
        var rates = new RateTracker();
        var rules = new RateRuleTracker();
        var policy = Policy(limit: 2);
        var rule = Rule(1, "/login*", 2);
        rates.Record("a", policy, T0);
        rules.Record(rule, "a", T0);

        var snapshot = Snapshot(policy, rule);
        for (var i = 0; i < 5; i++)
        {
            var answer = VolumePreview.For(policy, snapshot, "/login", "a",
                rates, rules, T0.AddSeconds(1), true);
            Assert.Equal(1, answer.EdgeBudget!.Count);
            Assert.Equal(1, answer.PathBudgets[0].Count);
        }

        // The next real request is the second of the window, not the sixth: a
        // preview that counted its own question would have refused it.
        Assert.Equal(2, rates.Record("a", policy, T0.AddSeconds(2)).Count);
        Assert.Equal(2, rules.Record(rule, "a", T0.AddSeconds(2)).Count);
    }

    [Fact]
    public void A_window_that_has_already_run_out_is_not_reported_as_a_running_budget()
    {
        var rates = new RateTracker();
        var rules = new RateRuleTracker();
        var policy = Policy(limit: 2, windowSeconds: 10);
        var rule = Rule(1, "/login*", 2, windowSeconds: 10);
        rates.Record("a", policy, T0);
        rules.Record(rule, "a", T0);

        var answer = VolumePreview.For(policy, Snapshot(policy, rule), "/login", "a",
            rates, rules, T0.AddSeconds(30), true);

        Assert.Null(answer.EdgeBudget);
        Assert.False(answer.PathBudgets[0].Counted);
        Assert.Equal(VolumePreview.VerdictWouldBeCounted, answer.Verdict);
    }
}
