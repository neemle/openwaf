using OpenWaf.Domain.Engine;
using OpenWaf.Domain.Policy;

namespace OpenWaf.Tests.Unit;

/// <summary>
/// The operator's question is "who is about to be banned", which is answered by
/// the current consecutive count. The durable observation row only keeps the
/// maximum ever seen, so a list built from it would show a source that has been
/// clean for an hour as if it were still standing at the gate.
/// </summary>
public sealed class LiveStreaksTests
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly EdgePolicy Policy = new()
    {
        StreakThreshold = 5,
        StreakWindow = TimeSpan.FromMinutes(5),
        StateIdleTtl = TimeSpan.FromMinutes(10)
    };

    [Fact]
    public void A_clean_answer_takes_the_source_out_of_the_list_even_though_the_record_remains()
    {
        var t = new StreakTracker();
        for (var i = 0; i < 4; i++) t.Observe("1.1.1.1", 404, ResponseClass.Refusal, Policy, T0.AddSeconds(i));
        t.Observe("1.1.1.1", 200, ResponseClass.Neutral, Policy, T0.AddSeconds(10));

        Assert.Empty(t.LiveStreaks(T0.AddSeconds(11), Policy, 10));
        Assert.Equal(4, t.Peek("1.1.1.1")!.MaxConsecutiveRefusals);
    }

    [Fact]
    public void The_list_is_ordered_by_how_close_a_source_is_to_a_ban_and_capped_by_the_limit()
    {
        var t = new StreakTracker();
        for (var i = 0; i < 3; i++) t.Observe("3.3.3.3", 404, ResponseClass.Refusal, Policy, T0.AddSeconds(i));
        for (var i = 0; i < 2; i++) t.Observe("2.2.2.2", 404, ResponseClass.Refusal, Policy, T0.AddSeconds(i));
        t.Observe("1.1.1.1", 404, ResponseClass.Refusal, Policy, T0);

        var live = t.LiveStreaks(T0.AddSeconds(5), Policy, 2);

        Assert.Equal(2, live.Count);
        Assert.Equal("3.3.3.3", live[0].SourceKey);
        Assert.Equal(3, live[0].ConsecutiveRefusals);
        Assert.Equal("2.2.2.2", live[1].SourceKey);
        Assert.Equal(2, live[1].ConsecutiveRefusals);
    }

    [Fact]
    public void Idle_sources_are_dropped_before_the_list_is_read()
    {
        var t = new StreakTracker();
        t.Observe("9.9.9.9", 404, ResponseClass.Refusal, Policy, T0);

        Assert.Single(t.LiveStreaks(T0.AddMinutes(1), Policy, 10));
        Assert.Empty(t.LiveStreaks(T0.AddMinutes(30), Policy, 10));
    }

    [Fact]
    public void ResetIfTracked_ends_a_standing_run_and_creates_nothing_for_a_source_it_has_never_seen()
    {
        var t = new StreakTracker();
        t.Observe("1.1.1.1", 404, ResponseClass.Refusal, Policy, T0);

        t.ResetIfTracked("9.9.9.9");
        Assert.Equal(1, t.TrackedCount);

        t.ResetIfTracked("1.1.1.1");
        Assert.Empty(t.LiveStreaks(T0.AddSeconds(1), Policy, 10));
        Assert.Equal(1, t.Peek("1.1.1.1")!.MaxConsecutiveRefusals);
    }

    [Fact]
    public void A_server_error_streak_shows_up_because_it_is_the_other_way_a_source_escalates()
    {
        var t = new StreakTracker();
        t.Observe("8.8.8.8", 503, ResponseClass.ServerError, Policy, T0);

        var live = t.LiveStreaks(T0.AddSeconds(1), Policy, 10);
        Assert.Single(live);
        Assert.Equal(0, live[0].ConsecutiveRefusals);
        Assert.Equal(1, live[0].ConsecutiveServerErrors);
    }
}
