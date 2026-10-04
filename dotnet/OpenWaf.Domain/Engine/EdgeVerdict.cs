namespace OpenWaf.Domain.Engine;

/// <summary>The one answer the edge gives a request. There is exactly one
/// place in the pipeline that may produce a non-Pass value.</summary>
public enum EdgeVerdict
{
    Pass = 0,
    /// <summary>Passed because the operator allowlisted the address. Wins over
    /// every other pillar, including a geo deny.</summary>
    PassAllowlisted = 1,
    /// <summary>Passed because the path is an always-pass prefix (admin API,
    /// health probes) — the recovery hatch for a self-blocked operator.</summary>
    PassBypassed = 2,
    BlockOperator = 3,
    BlockEngine = 4,
    GeoReject = 5,
    /// <summary>Refused by an operator-written request rule. Fires in Observe
    /// mode too: the mode switches off what the edge decides by itself, not
    /// what a human wrote down.</summary>
    BlockRule = 6,
    /// <summary>Passed. An observe-action request rule matched, and the guard
    /// records it — the verdict exists so "nothing matched" and "a rule matched
    /// and was told to watch" are different answers.</summary>
    PassRuleObserved = 7,
    /// <summary>Refused for asking too often (OPEN-56). Produced by the guard
    /// rather than by the ordered decision, because it is the only pillar that
    /// reads live state; it is still one answer from the one place that may
    /// refuse a request, and it deserves a name in the log for that.</summary>
    BlockRate = 8
}
