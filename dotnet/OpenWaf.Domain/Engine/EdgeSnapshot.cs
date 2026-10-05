using OpenWaf.Domain.Policy;
using OpenWaf.Domain.Security;

namespace OpenWaf.Domain.Engine;

/// <summary>
/// The immutable state the decision point reads. Built off the request path
/// on a TTL and swapped atomically, so a request never touches the database.
///
/// Blocks are split by provenance rather than by table: the two kinds are
/// looked up in a fixed order and a clear operation must be able to name one
/// kind without touching the other.
/// </summary>
public sealed record EdgeSnapshot
{
    public required DateTimeOffset GeneratedAt { get; init; }
    public required EdgePolicy Policy { get; init; }

    public IReadOnlyDictionary<string, BlockEntry> OperatorBlocks { get; init; }
        = new Dictionary<string, BlockEntry>(StringComparer.Ordinal);
    public IReadOnlyDictionary<string, BlockEntry> EngineBans { get; init; }
        = new Dictionary<string, BlockEntry>(StringComparer.Ordinal);
    /// <summary>The operator's range bans (OPEN-66), in the prefix-bucketed
    /// shape the request path can afford to ask. Kept out of
    /// <see cref="OperatorBlocks"/> because a range is not a key: it is a
    /// containment claim, and matching it by key would answer "is this address
    /// exactly this network address" rather than "is it inside it".</summary>
    public NetworkBanIndex OperatorRanges { get; init; } = NetworkBanIndex.Empty;

    public IReadOnlyList<AllowEntry> AllowEntries { get; init; } = [];
    public IReadOnlyDictionary<string, CountryRule> Countries { get; init; }
        = new Dictionary<string, CountryRule>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Operator-written request rules, in the order the operator wrote
    /// them. The first live match wins, so the listing an operator reads is the
    /// evaluation order — a list whose answer depended on insertion order
    /// hidden inside a dictionary would be unreadable.</summary>
    public IReadOnlyList<RequestRule> RequestRules { get; init; } = [];

    public static EdgeSnapshot Empty(EdgePolicy policy)
        => new() { GeneratedAt = DateTimeOffset.MinValue, Policy = policy };
}
