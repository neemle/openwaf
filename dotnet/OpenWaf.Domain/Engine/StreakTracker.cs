using OpenWaf.Domain.Policy;

namespace OpenWaf.Domain.Engine;

/// <summary>
/// The consecutive-streak counter. This is the piece the reference repo
/// already paid for twice over — <c>SuspiciousHitTrackerMiddleware</c> solved
/// write amplification and unbounded memory for a single status code; this
/// generalises the predicate and adds the streak, keeping both protections.
///
/// Two protections, both load-bearing:
///  * <b>Bounded memory.</b> At most <see cref="EdgePolicy.MaxTrackedSources"/>
///    sources are held; the least-recently-touched are evicted. Idle states
///    age out on their own.
///  * <b>No DB on the request path.</b> The tracker is in-memory only; a
///    background writer persists a coalesced snapshot at most once per source
///    per <see cref="EdgePolicy.ObservationWriteInterval"/>.
///
/// Streak semantics (Q1): a refusal counts toward the current streak only if
/// it lands within <see cref="EdgePolicy.StreakWindow"/> of the previous
/// refusal; otherwise the streak restarts at 1. A neutral response (2xx/3xx)
/// resets the refusal streak to zero — that is what "підряд" means, and it is
/// what keeps a shared-egress office from accumulating a ban across a whole
/// working day.
/// </summary>
public sealed class StreakTracker
{
    private readonly object _gate = new();
    private readonly Dictionary<string, StreakState> _states = new(StringComparer.Ordinal);
    private readonly LinkedList<string> _lru = new();

    public StreakOutcome Observe(
        string sourceKey,
        int statusCode,
        ResponseClass responseClass,
        EdgePolicy policy,
        DateTimeOffset now,
        RequestEvidence? evidence = null)
    {
        if (string.IsNullOrEmpty(sourceKey)) return StreakOutcome.None;

        lock (_gate)
        {
            var state = GetOrCreate(sourceKey, now);
            Touch(state);
            state.LastSeenAt = now;
            state.LastStatusCode = statusCode;
            if (evidence is not null) state.Apply(evidence.Value);

            switch (responseClass)
            {
                case ResponseClass.Refusal:
                    var withinWindow = state.LastRefusalAt is not null
                        && now - state.LastRefusalAt.Value <= policy.StreakWindow;
                    state.ConsecutiveRefusals = withinWindow ? state.ConsecutiveRefusals + 1 : 1;
                    state.LastRefusalAt = now;
                    state.TotalRefusals++;
                    if (state.ConsecutiveRefusals > state.MaxConsecutiveRefusals)
                        state.MaxConsecutiveRefusals = state.ConsecutiveRefusals;
                    state.ConsecutiveServerErrors = 0;
                    break;

                case ResponseClass.ServerError:
                    var withinErrorWindow = state.LastRefusalAt is not null
                        && now - state.LastRefusalAt.Value <= policy.StreakWindow;
                    state.ConsecutiveServerErrors = withinErrorWindow ? state.ConsecutiveServerErrors + 1 : 1;
                    state.LastRefusalAt = now;
                    if (state.ConsecutiveServerErrors > state.MaxConsecutiveServerErrors)
                        state.MaxConsecutiveServerErrors = state.ConsecutiveServerErrors;
                    // A server error is not a clean answer either, so it does
                    // not reset the refusal streak; it just does not extend it.
                    break;

                default:
                    state.ConsecutiveRefusals = 0;
                    state.ConsecutiveServerErrors = 0;
                    break;
            }

            var ban = responseClass == ResponseClass.Refusal
                && state.ConsecutiveRefusals >= policy.StreakThreshold;
            var alert = responseClass == ResponseClass.ServerError
                && state.ConsecutiveServerErrors >= policy.StreakThreshold;

            return new StreakOutcome(state.ConsecutiveRefusals, state.ConsecutiveServerErrors, ban, alert);
        }
    }

    /// <summary>Snapshot for the durable writer. Copies rather than hands out
    /// live objects, so the writer never reads half-updated state.</summary>
    public IReadOnlyList<StreakSnapshot> Snapshot(DateTimeOffset now, EdgePolicy policy)
    {
        lock (_gate)
        {
            EvictIdle(now, policy);
            var list = new List<StreakState>(_states.Count);
            foreach (var s in _states.Values)
            {
                if (s.HasEvidence) list.Add(s);
            }
            return list.Select(s => new StreakSnapshot(
                s.SourceKey,
                s.MaxConsecutiveRefusals,
                s.TotalRefusals,
                s.MaxConsecutiveServerErrors,
                s.LastStatusCode,
                s.LastPath,
                s.LastUserAgent,
                s.LastCountryCode,
                s.LastCity,
                s.LastRegion,
                s.LastSeenAt)).ToList();
        }
    }

    public StreakSnapshot? Peek(string sourceKey)
    {
        lock (_gate)
        {
            if (!_states.TryGetValue(sourceKey, out var s)) return null;
            return new StreakSnapshot(
                s.SourceKey, s.MaxConsecutiveRefusals, s.TotalRefusals, s.MaxConsecutiveServerErrors,
                s.LastStatusCode, s.LastPath, s.LastUserAgent, s.LastCountryCode, s.LastCity, s.LastRegion,
                s.LastSeenAt);
        }
    }

    public int TrackedCount { get { lock (_gate) return _states.Count; } }

    public void Forget(string sourceKey)
    {
        lock (_gate)
        {
            if (_states.Remove(sourceKey, out var s)) RemoveNode(s);
        }
    }

    private StreakState GetOrCreate(string sourceKey, DateTimeOffset now)
    {
        if (_states.TryGetValue(sourceKey, out var existing)) return existing;

        // Eviction happens before insertion, so the cap is a cap rather than
        // a target the map drifts past.
        while (_states.Count >= MaxCap) RemoveOldest();

        var created = new StreakState { SourceKey = sourceKey, LastSeenAt = now };
        _states[sourceKey] = created;
        created.LruNode = _lru.AddLast(sourceKey);
        return created;
    }

    // Read from the policy once per configuration change so the hot path
    // never dereferences the policy record for a bound.
    private int MaxCap = 10_000;

    public void Configure(EdgePolicy policy) => MaxCap = Math.Max(1, policy.MaxTrackedSources);

    private void Touch(StreakState state)
    {
        if (state.LruNode is null) return;
        _lru.Remove(state.LruNode);
        state.LruNode = _lru.AddLast(state.SourceKey);
    }

    private void RemoveOldest()
    {
        var oldest = _lru.First;
        if (oldest is null) return;
        _lru.RemoveFirst();
        _states.Remove(oldest.Value);
    }

    private void RemoveNode(StreakState s)
    {
        if (s.LruNode is not null)
        {
            _lru.Remove(s.LruNode);
            s.LruNode = null;
        }
    }

    private void EvictIdle(DateTimeOffset now, EdgePolicy policy)
    {
        if (_states.Count == 0) return;
        List<string>? stale = null;
        foreach (var kv in _states)
        {
            if (now - kv.Value.LastSeenAt > policy.StateIdleTtl)
            {
                stale ??= [];
                stale.Add(kv.Key);
            }
        }
        if (stale is null) return;
        foreach (var key in stale)
        {
            if (_states.Remove(key, out var s)) RemoveNode(s);
        }
    }
}
