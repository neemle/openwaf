namespace OpenWaf.Domain.Engine;

/// <summary>What one observed response produced.</summary>
/// <param name="AlertTriggered">A <c>server_error_streak</c> alert is due for
/// this response. Edge-triggered, not level-triggered: a storm of server
/// errors raises one alert on the crossing and then only as it doubles.</param>
/// <param name="BanAlertDue">The ban threshold is crossed (or has doubled) for
/// a refusal streak. In Observe mode this is the only thing that makes a dry
/// run visible, so it travels separately from <c>BanTriggered</c>, which is
/// true on every response once the threshold is behind it.</param>
public readonly record struct StreakOutcome(
    int ConsecutiveRefusals,
    int ConsecutiveServerErrors,
    bool BanTriggered,
    bool AlertTriggered,
    bool BanAlertDue)
{
    public static readonly StreakOutcome None = new(0, 0, false, false, false);
}
