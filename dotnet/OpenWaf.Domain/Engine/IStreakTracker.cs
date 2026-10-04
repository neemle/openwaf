using OpenWaf.Domain.Policy;

namespace OpenWaf.Domain.Engine;

/// <summary>
/// The streak store the edge talks to. Two implementations exist and the
/// deployment chooses one at startup, because the choice is about where the
/// counters live, not about what a streak means:
///
///  * <see cref="StreakTracker"/> — the in-process map. No I/O on the request
///    path, and a threshold counted per instance: measured in
///    <c>research/2026-10-01-multi-instance/</c>, four refusals split 2+2 over
///    two edges at a threshold of 3 produced no ban anywhere.
///  * <c>SharedStreakTracker</c> (Infrastructure) — the same rules applied to a
///    row in the database, so N edges mature one streak. Costs a round trip on
///    a path whose measured p95 is ~3 ms.
///
/// Both call <see cref="StreakRules.Apply"/> and nothing else, so the two
/// answers cannot drift apart on what counts as consecutive.
/// </summary>
public interface IStreakTracker
{
    StreakOutcome Observe(
        string sourceKey, int statusCode, ResponseClass responseClass,
        EdgePolicy policy, DateTimeOffset now, RequestEvidence? evidence = null);

    IReadOnlyList<StreakSnapshot> Snapshot(DateTimeOffset now, EdgePolicy policy);

    StreakSnapshot? Peek(string sourceKey);

    IReadOnlyList<LiveStreak> LiveStreaks(DateTimeOffset now, EdgePolicy policy, int limit);

    IReadOnlyList<LiveStreak> LiveStreaks(
        DateTimeOffset now, EdgePolicy policy, int limit, int offset, out int standingTotal);

    IReadOnlyList<LiveStreak> LiveStreaks(
        DateTimeOffset now, EdgePolicy policy, int limit, int offset, string? sourceKey,
        out int standingTotal);

    int TrackedCount { get; }

    void ResetIfTracked(string sourceKey);

    void Forget(string sourceKey);

    void Configure(EdgePolicy policy);
}
