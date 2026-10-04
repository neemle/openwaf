using OpenWaf.Domain.Engine;
using OpenWaf.Domain.Policy;
using Xunit;

namespace OpenWaf.Tests.Unit;

/// <summary>
/// The volume counter's arithmetic (OPEN-56). The enforcement is the guard's
/// business and is tested end to end; what lives here is the part that has to
/// be exactly right and cannot be seen from the outside: when a window starts,
/// which single request is allowed to call itself the breach, and what happens
/// to the map when the traffic is the kind that exists to grow it.
/// </summary>
public sealed class RateTrackerTests
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 4, 12, 0, 0, TimeSpan.Zero);

    private static EdgePolicy Policy(int limit = 3, int windowSeconds = 60) => new()
    {
        Rate = RateMode.Enforce,
        RateLimitPerWindow = limit,
        RateWindow = TimeSpan.FromSeconds(windowSeconds)
    };

    [Fact]
    public void The_budget_counts_requests_and_not_responses()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 3);

        for (var i = 1; i <= 3; i++)
        {
            var seen = tracker.Record("1.2.3.4", policy, T0.AddSeconds(i));
            Assert.Equal(i, seen.Count);
            Assert.False(seen.OverBudget);
            Assert.False(seen.BreachStarted);
        }

        var fourth = tracker.Record("1.2.3.4", policy, T0.AddSeconds(10));
        Assert.Equal(4, fourth.Count);
        Assert.True(fourth.OverBudget);
        Assert.True(fourth.BreachStarted);
    }

    [Fact]
    public void Only_the_request_that_crosses_is_the_breach()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 2);

        for (var i = 0; i < 10; i++)
            tracker.Record("1.2.3.4", policy, T0.AddSeconds(i));

        // One alert and one ban write per source per window, not one per
        // request: a flood is precisely the traffic that turns a per-request
        // durable write into the thing that takes the database down.
        var breaches = Enumerable.Range(0, 10)
            .Select(i => tracker.Record("9.9.9.9", policy, T0.AddSeconds(i)))
            .Count(r => r.BreachStarted);
        Assert.Equal(1, breaches);
    }

    [Fact]
    public void The_window_starts_at_the_sources_first_request_not_on_a_global_clock()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 1, windowSeconds: 60);

        var late = tracker.Record("1.2.3.4", policy, T0.AddSeconds(59));
        Assert.False(late.OverBudget);
        Assert.Equal(T0.AddSeconds(59), late.WindowStart);
        Assert.Equal(T0.AddSeconds(119), late.WindowEnd);

        // A source that arrives just before the imaginary global boundary is not
        // handed a one-second window: the limit is not a lottery on arrival time.
        var over = tracker.Record("1.2.3.4", policy, T0.AddSeconds(60));
        Assert.True(over.OverBudget);
        Assert.Equal(T0.AddSeconds(59), over.WindowStart);
    }

    [Fact]
    public void A_new_window_restarts_the_count_and_the_source_flows_again()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 2, windowSeconds: 30);

        tracker.Record("1.2.3.4", policy, T0);
        tracker.Record("1.2.3.4", policy, T0.AddSeconds(1));
        Assert.True(tracker.Record("1.2.3.4", policy, T0.AddSeconds(2)).OverBudget);

        var next = tracker.Record("1.2.3.4", policy, T0.AddSeconds(31));
        Assert.Equal(1, next.Count);
        Assert.False(next.OverBudget);
        Assert.Equal(T0.AddSeconds(31), next.WindowStart);
    }

    [Fact]
    public void Each_source_has_its_own_window_and_its_own_count()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 1);

        Assert.False(tracker.Record("1.2.3.4", policy, T0).OverBudget);
        Assert.True(tracker.Record("1.2.3.4", policy, T0).OverBudget);
        Assert.False(tracker.Record("5.6.7.8", policy, T0).OverBudget);
        Assert.Equal(2, tracker.TrackedCount);
    }

    [Fact]
    public void A_budget_of_zero_is_not_a_limit_and_refuses_nothing()
    {
        var tracker = new RateTracker();
        var policy = new EdgePolicy { Rate = RateMode.Enforce, RateLimitPerWindow = 0 };

        for (var i = 0; i < 5; i++)
            Assert.False(tracker.Record("1.2.3.4", policy, T0.AddSeconds(i)).OverBudget);
    }

    [Fact]
    public void The_map_is_bounded_so_a_farm_of_new_addresses_cannot_grow_the_process()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 5);
        tracker.Configure(policy with { MaxTrackedSources = 10 });

        for (var i = 0; i < 500; i++)
            tracker.Record($"10.0.0.{i % 251}", policy, T0.AddSeconds(i / 251));

        Assert.Equal(10, tracker.TrackedCount);
    }

    [Fact]
    public void An_idle_source_stops_being_counted()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 5);

        tracker.Record("1.2.3.4", policy, T0);
        Assert.Equal(1, tracker.TrackedCount);

        tracker.LiveRates(T0.AddHours(3), policy with { StateIdleTtl = TimeSpan.FromMinutes(10) },
            10, 0, out var live);
        Assert.Equal(0, live);
        Assert.Equal(0, tracker.TrackedCount);
    }

    [Fact]
    public void The_listing_shows_only_windows_that_are_still_running_biggest_first()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 10, windowSeconds: 30);

        for (var i = 0; i < 4; i++) tracker.Record("1.2.3.4", policy, T0);
        for (var i = 0; i < 2; i++) tracker.Record("5.6.7.8", policy, T0);
        // A window that has already run out is about to restart at zero.
        tracker.Record("9.9.9.9", policy, T0.AddSeconds(-120));

        var rows = tracker.LiveRates(T0.AddSeconds(10), policy, 10, 0, out var total);
        Assert.Equal(2, total);
        Assert.Equal(2, rows.Count);
        Assert.Equal("1.2.3.4", rows[0].SourceKey);
        Assert.Equal(4, rows[0].Count);
        Assert.False(rows[0].OverBudget);
        Assert.Equal(T0.AddSeconds(30), rows[0].WindowEnd);
    }

    [Fact]
    public void A_filtered_listing_counts_only_what_it_shows()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 10);

        tracker.Record("1.2.3.4", policy, T0);
        tracker.Record("5.6.7.8", policy, T0);

        var rows = tracker.LiveRates(T0, policy, 10, 0, "5.6.7.8", out var total);
        Assert.Single(rows);
        Assert.Equal(1, total);
        Assert.Equal(2, tracker.TrackedCount);
    }

    [Fact]
    public void Forgetting_a_source_clears_its_window()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 1);

        tracker.Record("1.2.3.4", policy, T0);
        Assert.True(tracker.Record("1.2.3.4", policy, T0).OverBudget);

        tracker.Forget("1.2.3.4");
        Assert.Equal(0, tracker.TrackedCount);
        Assert.False(tracker.Record("1.2.3.4", policy, T0).OverBudget);
    }

    [Fact]
    public void A_source_without_an_address_costs_nothing_and_claims_nothing()
    {
        var tracker = new RateTracker();
        var policy = Policy(limit: 1);

        var seen = tracker.Record("", policy, T0);
        Assert.Equal(0, seen.Count);
        Assert.False(seen.OverBudget);
        Assert.False(seen.BreachStarted);
        Assert.Equal(0, tracker.TrackedCount);
    }
}
