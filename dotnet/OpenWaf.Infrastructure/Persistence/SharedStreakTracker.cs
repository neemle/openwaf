using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OpenWaf.Domain.Engine;
using OpenWaf.Domain.Policy;
using OpenWaf.Domain.Security;

namespace OpenWaf.Infrastructure.Persistence;

/// <summary>
/// The streak map moved into the database, so N edges mature one streak instead
/// of N streaks (OPEN-52).
///
/// The rules are not reimplemented here: this calls <see cref="StreakRules.Apply"/>
/// against a row, exactly as the in-process <see cref="StreakTracker"/> calls it
/// against a <see cref="StreakState"/>. A second copy of those rules would put
/// the drift back where this class exists to remove it.
///
/// What it costs, stated: one database round trip per observed response, on a
/// request path whose measured p95 is ~3 ms, and one optimistic-concurrency
/// retry when two edges touch the same source at the same moment. That is the
/// price of a threshold that means the same thing behind a load balancer; the
/// default remains the in-process map, and the deployment decides.
/// </summary>
public sealed class SharedStreakTracker : IStreakTracker
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<SharedStreakTracker> _log;

    /// <summary>Two edges racing on one row is the normal case here, not a
    /// corner. The loser re-reads the winner's row and re-applies the rules, so
    /// both refusals are counted; the retry bound is there so a pathological
    /// contention loop cannot pin a request thread forever.</summary>
    private const int ContentionRetries = 3;

    public SharedStreakTracker(IServiceScopeFactory scopeFactory, ILogger<SharedStreakTracker> log)
    {
        _scopeFactory = scopeFactory;
        _log = log;
    }

    /// <summary>Sync on purpose: <see cref="IStreakTracker.Observe"/> sits on
    /// the request path between the upstream's answer and the operator's view of
    /// it, and EF Core's synchronous API is real. Making this async would change
    /// the interface for every caller to wrap a completed value.</summary>
    public StreakOutcome Observe(
        string sourceKey, int statusCode, ResponseClass responseClass,
        EdgePolicy policy, DateTimeOffset now, RequestEvidence? evidence = null)
    {
        if (string.IsNullOrEmpty(sourceKey)) return StreakOutcome.None;

        for (var attempt = 0; ; attempt++)
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();
            try
            {
                var row = db.Streaks.FirstOrDefault(t => t.SourceKey == sourceKey);
                var isNew = row is null;
                row ??= new SourceStreak { SourceKey = sourceKey, LastSeenAt = now };

                var state = Read(row);
                var outcome = StreakRules.Apply(state, statusCode, responseClass, policy, now, evidence);
                Write(row, state);
                row.Version++;

                if (isNew) db.Streaks.Add(row);
                db.SaveChanges();
                return outcome;
            }
            catch (DbUpdateConcurrencyException) when (attempt < ContentionRetries)
            {
                // Another edge wrote this source between the read and the write.
                // Counting on top of its row is the whole point: dropping this
                // refusal is how the threshold goes wrong again.
                _log.LogDebug("SharedStreaks: contention on {Key}; retrying against the winner's row.", sourceKey);
            }
            catch (DbUpdateException) when (attempt < ContentionRetries)
            {
                // Another edge inserted the same key between the read and the
                // insert. The retry finds that row and counts on it.
                _log.LogDebug("SharedStreaks: insert raced for {Key}; retrying.", sourceKey);
            }
        }
    }

    public IReadOnlyList<StreakSnapshot> Snapshot(DateTimeOffset now, EdgePolicy policy)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();
        EvictIdle(db, now, policy);
        return db.Streaks.AsNoTracking()
            .Where(t => t.TotalRefusals > 0 || t.MaxConsecutiveServerErrors > 0)
            .ToList()
            .Select(t => new StreakSnapshot(
                t.SourceKey, t.MaxConsecutiveRefusals, t.TotalRefusals, t.MaxConsecutiveServerErrors,
                t.LastStatusCode, t.LastPath, t.LastUserAgent, t.LastCountryCode, t.LastCity, t.LastRegion,
                t.LastSeenAt))
            .ToList();
    }

    public StreakSnapshot? Peek(string sourceKey)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();
        var t = db.Streaks.AsNoTracking().FirstOrDefault(x => x.SourceKey == sourceKey);
        return t is null ? null : new StreakSnapshot(
            t.SourceKey, t.MaxConsecutiveRefusals, t.TotalRefusals, t.MaxConsecutiveServerErrors,
            t.LastStatusCode, t.LastPath, t.LastUserAgent, t.LastCountryCode, t.LastCity, t.LastRegion,
            t.LastSeenAt);
    }

    public IReadOnlyList<LiveStreak> LiveStreaks(DateTimeOffset now, EdgePolicy policy, int limit)
        => LiveStreaks(now, policy, limit, 0, out _);

    public IReadOnlyList<LiveStreak> LiveStreaks(
        DateTimeOffset now, EdgePolicy policy, int limit, int offset, out int standingTotal)
        => LiveStreaks(now, policy, limit, offset, null, out standingTotal);

    /// <summary>Same contract as the in-process listing: only sources with
    /// something standing, worst first, and <c>standingTotal</c> counted over the
    /// filtered set so a filtered page cannot claim a cut that did not happen.</summary>
    public IReadOnlyList<LiveStreak> LiveStreaks(
        DateTimeOffset now, EdgePolicy policy, int limit, int offset, string? sourceKey,
        out int standingTotal)
    {
        var take = Math.Max(1, limit);
        var skip = Math.Max(0, offset);
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();
        EvictIdle(db, now, policy);

        var query = db.Streaks.AsNoTracking()
            .Where(t => t.ConsecutiveRefusals > 0 || t.ConsecutiveServerErrors > 0);
        if (sourceKey is not null) query = query.Where(t => t.SourceKey == sourceKey);

        standingTotal = query.Count();
        return query
            .OrderByDescending(t => t.ConsecutiveRefusals)
            .ThenByDescending(t => t.ConsecutiveServerErrors)
            .ThenByDescending(t => t.LastSeenAt)
            .Skip(skip).Take(take)
            .ToList()
            .Select(t => new LiveStreak(
                t.SourceKey, t.ConsecutiveRefusals, t.ConsecutiveServerErrors,
                t.LastStatusCode, t.LastPath, t.LastCountryCode, t.LastSeenAt))
            .ToList();
    }

    public int TrackedCount
    {
        get
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();
            return db.Streaks.Count();
        }
    }

    /// <summary>A clean answer ends the run. One statement, no read: this runs
    /// for every 2xx/3xx, which is most of the traffic, and a source nobody has
    /// ever seen must cost as little here as it does in the in-process map.</summary>
    public void ResetIfTracked(string sourceKey)
    {
        if (string.IsNullOrEmpty(sourceKey)) return;
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();
        db.Streaks
            .Where(t => t.SourceKey == sourceKey && (t.ConsecutiveRefusals > 0 || t.ConsecutiveServerErrors > 0))
            .ExecuteUpdate(u => u
                .SetProperty(t => t.ConsecutiveRefusals, 0)
                .SetProperty(t => t.ConsecutiveServerErrors, 0)
                .SetProperty(t => t.LastAlertedRefusals, 0)
                .SetProperty(t => t.LastAlertedServerErrors, 0));
    }

    public void Forget(string sourceKey)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();
        db.Streaks.Where(t => t.SourceKey == sourceKey).ExecuteDelete();
    }

    /// <summary>No cap to carry: <see cref="EdgePolicy.MaxTrackedSources"/>
    /// bounds a process's memory, and this store is bounded by time instead —
    /// idle rows are dropped when read (<see cref="EvictIdle"/>) and pruned by
    /// the retention worker.</summary>
    public void Configure(EdgePolicy policy) { }

    private static void EvictIdle(OpenWafDbContext db, DateTimeOffset now, EdgePolicy policy)
    {
        if (policy.StateIdleTtl <= TimeSpan.Zero) return;
        db.Streaks.Where(t => t.LastSeenAt < now - policy.StateIdleTtl).ExecuteDelete();
    }

    private static StreakState Read(SourceStreak row) => new()
    {
        SourceKey = row.SourceKey,
        ConsecutiveRefusals = row.ConsecutiveRefusals,
        MaxConsecutiveRefusals = row.MaxConsecutiveRefusals,
        TotalRefusals = row.TotalRefusals,
        ConsecutiveServerErrors = row.ConsecutiveServerErrors,
        MaxConsecutiveServerErrors = row.MaxConsecutiveServerErrors,
        LastAlertedRefusals = row.LastAlertedRefusals,
        LastAlertedServerErrors = row.LastAlertedServerErrors,
        LastRefusalAt = row.LastRefusalAt,
        LastSeenAt = row.LastSeenAt,
        LastStatusCode = row.LastStatusCode,
        LastPath = row.LastPath,
        LastUserAgent = row.LastUserAgent,
        LastCountryCode = row.LastCountryCode,
        LastCity = row.LastCity,
        LastRegion = row.LastRegion
    };

    private static void Write(SourceStreak row, StreakState state)
    {
        row.ConsecutiveRefusals = state.ConsecutiveRefusals;
        row.MaxConsecutiveRefusals = state.MaxConsecutiveRefusals;
        row.TotalRefusals = state.TotalRefusals;
        row.ConsecutiveServerErrors = state.ConsecutiveServerErrors;
        row.MaxConsecutiveServerErrors = state.MaxConsecutiveServerErrors;
        row.LastAlertedRefusals = state.LastAlertedRefusals;
        row.LastAlertedServerErrors = state.LastAlertedServerErrors;
        row.LastRefusalAt = state.LastRefusalAt;
        row.LastSeenAt = state.LastSeenAt;
        row.LastStatusCode = state.LastStatusCode;
        row.LastPath = state.LastPath;
        row.LastUserAgent = state.LastUserAgent;
        row.LastCountryCode = state.LastCountryCode;
        row.LastCity = state.LastCity;
        row.LastRegion = state.LastRegion;
    }
}
