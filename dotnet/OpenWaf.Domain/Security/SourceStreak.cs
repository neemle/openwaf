namespace OpenWaf.Domain.Security;

/// <summary>
/// The streak counters for one source, held in the database instead of in one
/// process's memory (OPEN-52).
///
/// This is what makes a threshold of 3 mean three refusals across a fleet.
/// Measured in <c>research/2026-10-01-multi-instance/</c>: four refusals from
/// one address, two per edge, at a threshold of 3, produced no ban anywhere —
/// each edge was counting its own map. The block list was already shared
/// through the database; the streak map was the half that was not.
///
/// One row per source key, upserted rather than appended — the same shape that
/// keeps a scanner farm from turning the edge into an append-only log. The row
/// ages out on <see cref="LastSeenAt"/>: idle rows are dropped when they are
/// read past <see cref="EdgePolicy.StateIdleTtl"/> and pruned by the retention
/// worker, so the table is bounded by traffic, not by how long the process runs.
/// </summary>
public sealed class SourceStreak
{
    public string SourceKey { get; init; } = string.Empty;

    public int ConsecutiveRefusals { get; set; }
    public int MaxConsecutiveRefusals { get; set; }
    public int TotalRefusals { get; set; }
    public int ConsecutiveServerErrors { get; set; }
    public int MaxConsecutiveServerErrors { get; set; }

    /// <summary>The count the last alert of each kind was raised at, for this
    /// episode — the field that makes the alerts edge-triggered rather than
    /// per-request. Shared, so two edges do not each raise their own first
    /// alert for one outage.</summary>
    public int LastAlertedRefusals { get; set; }
    public int LastAlertedServerErrors { get; set; }

    public DateTimeOffset? LastRefusalAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;

    public int? LastStatusCode { get; set; }
    public string? LastPath { get; set; }
    public string? LastUserAgent { get; set; }
    public string? LastCountryCode { get; set; }
    public string? LastCity { get; set; }
    public string? LastRegion { get; set; }

    /// <summary>Optimistic concurrency. Two edges reading the same row and both
    /// writing is the normal case behind a load balancer, not a corner: without
    /// this, the second write silently drops the first edge's refusal and the
    /// threshold is wrong again — the exact bug this table exists to fix. The
    /// loser gets <c>DbUpdateConcurrencyException</c> and re-applies the rules
    /// against the winner's row.</summary>
    public int Version { get; set; }
}
