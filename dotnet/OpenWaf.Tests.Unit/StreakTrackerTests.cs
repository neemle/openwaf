using OpenWaf.Domain.Engine;
using OpenWaf.Domain.Policy;

namespace OpenWaf.Tests.Unit;

public sealed class StreakTrackerTests
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly EdgePolicy Policy = new() { StreakThreshold = 3, StreakWindow = TimeSpan.FromMinutes(5) };

    private static StreakOutcome Refusal(StreakTracker t, string key, DateTimeOffset at, int status = 404)
        => t.Observe(key, status, ResponseClass.Refusal, Policy, at);

    [Fact]
    public void Three_refusals_in_a_row_ban()
    {
        var t = new StreakTracker();
        Assert.False(Refusal(t, "1.1.1.1", T0).BanTriggered);
        Assert.False(Refusal(t, "1.1.1.1", T0.AddSeconds(10)).BanTriggered);
        Assert.True(Refusal(t, "1.1.1.1", T0.AddSeconds(20)).BanTriggered);
    }

    [Fact]
    public void A_gap_longer_than_the_window_restarts_the_streak()
    {
        var t = new StreakTracker();
        Refusal(t, "1.1.1.1", T0);
        Refusal(t, "1.1.1.1", T0.AddMinutes(1));
        var afterGap = Refusal(t, "1.1.1.1", T0.AddMinutes(1).AddMinutes(6));

        Assert.Equal(1, afterGap.ConsecutiveRefusals);
        Assert.False(afterGap.BanTriggered);
    }

    [Fact]
    public void A_successful_response_resets_the_streak_because_pidryad_means_consecutive()
    {
        var t = new StreakTracker();
        Refusal(t, "1.1.1.1", T0);
        Refusal(t, "1.1.1.1", T0.AddSeconds(1));
        t.Observe("1.1.1.1", 200, ResponseClass.Neutral, Policy, T0.AddSeconds(2));

        Assert.False(Refusal(t, "1.1.1.1", T0.AddSeconds(3)).BanTriggered);
    }

    [Fact]
    public void A_run_of_server_errors_alerts_and_never_bans()
    {
        var t = new StreakTracker();
        StreakOutcome last = default;
        for (var i = 0; i < 10; i++)
        {
            last = t.Observe("1.1.1.1", 502, ResponseClass.ServerError, Policy, T0.AddSeconds(i));
        }

        Assert.True(last.AlertTriggered);
        Assert.False(last.BanTriggered);
    }

    [Fact]
    public void A_server_error_does_not_extend_a_refusal_streak()
    {
        var t = new StreakTracker();
        Refusal(t, "1.1.1.1", T0);
        t.Observe("1.1.1.1", 500, ResponseClass.ServerError, Policy, T0.AddSeconds(1));
        var next = Refusal(t, "1.1.1.1", T0.AddSeconds(2));

        Assert.Equal(2, next.ConsecutiveRefusals);
    }

    [Fact]
    public void Sources_are_counted_separately()
    {
        var t = new StreakTracker();
        Refusal(t, "1.1.1.1", T0);
        Refusal(t, "1.1.1.1", T0.AddSeconds(1));
        var other = Refusal(t, "2.2.2.2", T0.AddSeconds(2));

        Assert.False(other.BanTriggered);
        Assert.Equal(1, other.ConsecutiveRefusals);
    }

    [Fact]
    public void The_map_is_bounded_so_a_scanner_cannot_grow_the_process()
    {
        var policy = Policy with { MaxTrackedSources = 100 };
        var t = new StreakTracker();
        t.Configure(policy);

        for (var i = 0; i < 5_000; i++)
        {
            t.Observe($"10.0.{i / 256}.{i % 256}", 404, ResponseClass.Refusal, policy, T0);
        }

        Assert.True(t.TrackedCount <= 100, $"tracked {t.TrackedCount}");
    }

    [Fact]
    public void Idle_states_age_out()
    {
        var policy = Policy with { StateIdleTtl = TimeSpan.FromMinutes(1) };
        var t = new StreakTracker();
        t.Observe("1.1.1.1", 404, ResponseClass.Refusal, policy, T0);

        t.Snapshot(T0.AddMinutes(2), policy);

        Assert.Equal(0, t.TrackedCount);
    }

    [Fact]
    public void Snapshots_are_copies_not_live_state()
    {
        var t = new StreakTracker();
        Refusal(t, "1.1.1.1", T0);
        var before = t.Peek("1.1.1.1")!;
        Refusal(t, "1.1.1.1", T0.AddSeconds(1));

        Assert.Equal(1, before.TotalRefusals);
        Assert.Equal(2, t.Peek("1.1.1.1")!.TotalRefusals);
    }
}
