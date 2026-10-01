namespace OpenWaf.Domain.Policy;

/// <summary>
/// The operator's toggle over the automatic pillar (ruling R1: automatic
/// blocking is a mode, the manual list is untouched by it). Three states
/// rather than two, because "off" and "not yet trusted" are different
/// intentions and an operator needs a way to watch the engine decide without
/// letting it act.
/// </summary>
public enum EnforcementMode
{
    /// <summary>Engine does not act. Observation still runs, so evidence and
    /// candidate bans are visible; nothing is blocked.</summary>
    Off = 0,

    /// <summary>Engine decides and records candidate bans, but the decision
    /// point does not enforce them. Dry run.</summary>
    Observe = 1,

    /// <summary>Engine bans are enforced at the decision point.</summary>
    Enforce = 2
}
