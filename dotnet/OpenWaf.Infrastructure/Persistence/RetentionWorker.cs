using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenWaf.Domain.Security;

namespace OpenWaf.Infrastructure.Persistence;

/// <summary>
/// Retention (Q8). The edge stores aggregates, not a request log, so the
/// privacy question the reference repo left open for <c>SiteVisit</c> — how
/// long a raw IP may sit in the database — has a bounded answer here: idle
/// observations and expired engine bans age out on a timer.
/// </summary>
public sealed class RetentionWorker : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly EdgePolicyProvider _policy;
    private readonly DurabilityHealth _health;
    private readonly ILogger<RetentionWorker> _log;
    private readonly TimeSpan _interval = TimeSpan.FromMinutes(30);

    public RetentionWorker(IServiceScopeFactory scopeFactory, EdgePolicyProvider policy, DurabilityHealth health, ILogger<RetentionWorker> log)
    {
        _scopeFactory = scopeFactory;
        _policy = policy;
        _health = health;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await Task.Delay(_interval, stoppingToken); }
            catch (TaskCanceledException) { return; }
            try { await PruneAsync(CancellationToken.None); }
            catch (Exception ex) { _log.LogWarning(ex, "RetentionWorker: prune failed."); }
        }
    }

    internal async Task PruneAsync(CancellationToken ct)
    {
        var policy = _policy.Current;
        var now = DateTimeOffset.UtcNow;

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();

        try
        {
            await db.Observations.Where(o => o.LastSeenAt < now - policy.ObservationRetention).ExecuteDeleteAsync(ct);
            await db.Blocks
                .Where(b => b.Source == BlockSource.Engine && b.ExpiresAt != null && b.ExpiresAt < now - policy.BanRetention)
                .ExecuteDeleteAsync(ct);
            await db.Alerts.Where(a => a.CreatedAt < now - policy.BanRetention).ExecuteDeleteAsync(ct);

            // The push queue keeps its rows after they resolve, so "how many were
            // delivered" and "what did we give up on" are counts of rows rather
            // than counters that reset on restart. That only holds while the table
            // stays short, so resolved rows age out on the same window as the
            // alerts they came from. Still-pending rows are never pruned: a
            // delivery that is owed outlives the alert row it was copied from
            // (OPEN-60), which is exactly why the payload is copied.
            await db.AlertPushes
                .Where(p => (p.PushedAt != null || p.GivenUpAt != null) && p.CreatedAt < now - policy.BanRetention)
                .ExecuteDeleteAsync(ct);
            // The shared streak map (OPEN-52) is the one table this edge writes
            // on the request path, so it is also the one that could grow without
            // bound if nothing swept it. Same window as observations: a source
            // key stops being kept after this long without traffic.
            await db.Streaks.Where(t => t.LastSeenAt < now - policy.ObservationRetention).ExecuteDeleteAsync(ct);

            // The change log (OPEN-64) is bounded twice, and the second bound is
            // the one the age window cannot provide: an operator scripting a
            // thousand rule edits inside a week would otherwise grow a table
            // whose whole use is being readable. The oldest rows go first, so
            // what survives is the recent history an operator actually asks for.
            var changeAge = now - policy.ChangeRetention;
            await db.ConfigChanges.Where(c => c.At < changeAge).ExecuteDeleteAsync(ct);
            var held = await db.ConfigChanges.CountAsync(ct);
            var excess = held - policy.ChangeLogMaxRows;
            if (excess > 0)
            {
                var oldest = await db.ConfigChanges.OrderBy(c => c.Id).Select(c => c.Id)
                    .Take(excess).ToListAsync(ct);
                await db.ConfigChanges.Where(c => oldest.Contains(c.Id)).ExecuteDeleteAsync(ct);
            }
            _health.RecordSuccess(DurabilityHealth.Retention);
        }
        catch (Exception ex)
        {
            // The retention promise is a privacy promise: aggregates age out on
            // purpose. A prune that fails and only logs leaves idle sources in
            // the database longer than the README says they are kept, with no
            // way for an operator to tell "nothing was due" from "this has not
            // run in a week". Counted here and reported on /state; deliberately
            // NOT a readiness failure — see Program.cs.
            _health.RecordFailure(DurabilityHealth.Retention, ex);
            throw;
        }
    }
}
