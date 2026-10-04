namespace OpenWaf.Edge.Pipeline;

/// <summary>
/// Counts observe-action rule matches and decides when one is worth an alert.
///
/// An observe rule exists to answer "what would this have blocked?" — but a
/// match per request is a log line, not an answer, and an alert per match is
/// the alert-storm failure this project already fixed once for 5xx streaks
/// ("a server-error storm alerts on the crossing and the doublings, not once
/// per request"). So the ledger counts every match and reports at most once
/// per rule per interval, carrying how many matched and since when.
///
/// In-process on purpose. The count is a question about this edge's traffic;
/// the rule itself is shared through the database, the tally is not.
/// </summary>
public sealed class RuleMatchLedger
{
    /// <summary>How often one observe rule may raise an alert. 15 minutes is
    /// short enough that an operator adding a rule sees the first answer inside
    /// a coffee, and long enough that a scan lasting an hour is one alert.</summary>
    public const int ReportIntervalMinutes = 15;

    private sealed class Entry
    {
        public int Matches;
        public int Total;
        public DateTimeOffset WindowStart = DateTimeOffset.UtcNow;
        public DateTimeOffset LastReport = DateTimeOffset.MinValue;
    }

    private readonly Dictionary<long, Entry> _entries = new();
    private readonly object _gate = new();

    /// <summary>Records one match. Returns the window to report — how many
    /// matched and since when — when this rule is due an alert, otherwise null.
    /// The first match of a rule reports immediately: an operator who has just
    /// written a rule wants to know it matches something, not in a quarter.</summary>
    public (int Matches, DateTimeOffset Since)? RecordAndReport(long ruleId, DateTimeOffset now)
    {
        lock (_gate)
        {
            if (!_entries.TryGetValue(ruleId, out var entry))
                _entries[ruleId] = entry = new Entry { WindowStart = now };

            entry.Matches++;
            entry.Total++;

            if (now - entry.LastReport < TimeSpan.FromMinutes(ReportIntervalMinutes)) return null;

            var report = (entry.Matches, entry.WindowStart);
            entry.Matches = 0;
            entry.WindowStart = now;
            entry.LastReport = now;
            return report;
        }
    }

    /// <summary>Every match this process has seen for the rule, reported or
    /// not. The listing shows this rather than the window count: an operator
    /// reading "watching" wants to know whether the pattern names anything at
    /// all, and "0 since the last report" would answer that with a lie.</summary>
    public IReadOnlyDictionary<long, int> Snapshot()
    {
        lock (_gate)
        {
            var copy = new Dictionary<long, int>();
            foreach (var (id, e) in _entries) copy[id] = e.Total;
            return copy;
        }
    }
}
