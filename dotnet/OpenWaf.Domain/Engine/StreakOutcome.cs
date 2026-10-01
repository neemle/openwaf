namespace OpenWaf.Domain.Engine;

/// <summary>What one observed response produced.</summary>
public readonly record struct StreakOutcome(
    int ConsecutiveRefusals,
    int ConsecutiveServerErrors,
    bool BanTriggered,
    bool AlertTriggered)
{
    public static readonly StreakOutcome None = new(0, 0, false, false);
}
