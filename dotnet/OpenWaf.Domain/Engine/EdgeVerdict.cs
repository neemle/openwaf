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
    GeoReject = 5
}
