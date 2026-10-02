using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace OpenWaf.Infrastructure.Persistence;

/// <summary>
/// Re-attempts the bans the engine decided and could not write.
///
/// Without this, a ban-write failure is only repaired by the attacker coming
/// back. Measured on the shipped image (2026-10-02): writes to block_entries
/// aborted by triggers, five refusals, then the triggers REMOVED — write path
/// healthy, zero triggers — and no further traffic. /readyz answered 503 at
/// t+30, t+60, t+90 and t+120 s with banWriteFailures and bansNotWritten
/// unmoved, because the only event that clears the ban pillar is a successful
/// ban write and the only thing that produced one was a fresh threshold
/// crossing. Readiness — what an orchestrator uses to keep an edge in rotation
/// — was coupled to attack traffic.
///
/// The cadence matches the other writers (15 s) and the work is bounded by the
/// pending set, which is bounded by the number of distinct sources the engine
/// has decided to ban. A dead database cannot turn this into a hot loop over an
/// unbounded set; it retries the same small set, and the ban pillar's counter
/// already says that is happening.
/// </summary>
public sealed class PendingBanRetryWorker : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(15);
    private readonly BlockStore _store;
    private readonly ILogger<PendingBanRetryWorker> _log;

    public PendingBanRetryWorker(BlockStore store, ILogger<PendingBanRetryWorker> log)
    {
        _store = store;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await Task.Delay(Interval, stoppingToken); }
            catch (TaskCanceledException) { return; }

            try
            {
                var written = await _store.RetryPendingBansAsync(stoppingToken);
                if (written > 0)
                    _log.LogInformation("PendingBanRetry: {Count} ban(s) that had failed to reach storage are "
                        + "now in force; readiness returns on this write, not on a timer.", written);
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                // The retry pass failing is itself a write-path event, and the
                // ban pillar's counter is what the operator sees; logging here
                // keeps the loop alive so the next pass can try again.
                _log.LogWarning(ex, "PendingBanRetry: the retry pass failed; {Count} ban(s) still pending.",
                    _store.PendingBanRetries);
            }
        }
    }
}
