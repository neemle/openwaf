using OpenWaf.Domain.Security;
using OpenWaf.Infrastructure.Persistence;

namespace OpenWaf.Edge.Admin;

internal sealed record BlockDto(
    long Id,
    string SourceKey,
    string Source,
    /// <summary>"address" or "range" (OPEN-66). One list, two shapes, and the
    /// row has to say which it is: a /24 that refuses every visitor inside it is
    /// not a narrower claim than one address, and a page that draws them the same
    /// way teaches an operator to mis-read their own list.</summary>
    string Kind,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt,
    bool Live,
    string? Reason,
    string? RedirectTo,
    int? ConsecutiveRefusals,
    int? LastStatusCode,
    string? LastPath,
    string? LastUserAgent,
    string? LastCountryCode,
    string? LastCity);

internal sealed record NewBlockRequest(string Ip, string? Reason, string? RedirectTo,
    int? ExpiresInMinutes);

internal sealed record StreakDto(
    string SourceKey,
    int ConsecutiveRefusals,
    int ConsecutiveServerErrors,
    int? LastStatusCode,
    string? LastPath,
    string? LastCountryCode,
    DateTimeOffset LastSeenAt);

internal sealed record AllowDto(
    long Id,
    string Match,
    string? Note,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt,
    /// <summary>What the engine will answer for this match right now. The
    /// expiry is a column; this is the decision made from it, and the two
    /// disagree the moment a row ages — which is the whole reason the row is
    /// not the answer.</summary>
    bool Live);

internal sealed record NewAllowRequest(string Match, string? Note, int? ExpiresInMinutes);

/// <summary>An operator-written request rule, with what it has matched since it
/// was last reported — an observe rule that reports nothing is indistinguishable
/// from one that matches nothing, and the whole point of observe is to answer
/// that question.</summary>
internal sealed record RuleDto(
    long Id,
    string Pattern,
    string Action,
    string? Note,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt,
    bool Live,
    int Matches);

internal sealed record NewRuleRequest(string Pattern, string? Action, string? Note, int? ExpiresInMinutes);

/// <summary>A request budget written for one path, with what it is counting
/// right now: a budget nobody has blown yet and a budget nobody can blow look
/// the same on paper, and only one of them is worth keeping.</summary>
internal sealed record RateRuleDto(
    long Id,
    string Pattern,
    int LimitPerWindow,
    int WindowSeconds,
    string? Note,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt,
    bool Live,
    int TrackedSources,
    int OverBudgetNow,
    int LiveWindows);

internal sealed record NewRateRuleRequest(
    string Pattern,
    int? LimitPerWindow,
    int? WindowSeconds,
    string? Note,
    int? ExpiresInMinutes);

internal sealed record PolicyDto(
    string Mode,
    int StreakThreshold,
    double StreakWindowMinutes,
    double BanDurationMinutes,
    string RefusalRange,
    string ServerErrorRange,
    string Geo,
    bool TrustProxyHeaders,
    int MaxTrackedSources,
    int Ipv4KeyPrefixLength,
    int Ipv6KeyPrefixLength,
    int EngineBlockStatus,
    int OperatorBlockStatus,
    IReadOnlyList<string> DefaultRedirectTargets,
    int ObservationRetentionDays,
    int BanRetentionDays,
    string RateMode,
    int RateLimitPerWindow,
    double RateWindowSeconds,
    int NetblockCandidateBans,
    int NetblockPrefixV4,
    int NetblockPrefixV6);

/// <summary>Every field is optional and null means "leave it alone" — a
/// partial update is the only sane shape for a live policy knob.</summary>
internal sealed record PolicyUpdateRequest(
    string? Mode,
    int? StreakThreshold,
    double? StreakWindowMinutes,
    double? BanDurationMinutes,
    string? RefusalRange,
    string? ServerErrorRange,
    string? Geo,
    bool? TrustProxyHeaders,
    int? MaxTrackedSources,
    int? Ipv4KeyPrefixLength,
    int? Ipv6KeyPrefixLength,
    int? EngineBlockStatus,
    int? OperatorBlockStatus,
    string[]? DefaultRedirectTargets,
    string? RateMode,
    int? RateLimitPerWindow,
    double? RateWindowSeconds,
    int? NetblockCandidateBans,
    int? NetblockPrefixV4,
    int? NetblockPrefixV6);

/// <summary>A block the edge's own bans point at (OPEN-67), as the surface
/// shows it. Nothing here is a decision: the row says how many live engine bans
/// sit inside the block and whether the operator already banned it.</summary>
internal sealed record NetblockDto(
    /// <summary>The block, in the CIDR spelling the block form takes.</summary>
    string Match,
    int Prefix,
    int Bans,
    DateTimeOffset FirstBanAt,
    DateTimeOffset LastBanAt,
    IReadOnlyList<string> Sample,
    bool AlreadyBanned);

/// <summary>One source's live volume window, as the limiter is counting it
/// right now (OPEN-56).</summary>
internal sealed record RateSourceDto(
    string SourceKey,
    int Count,
    DateTimeOffset WindowStart,
    DateTimeOffset WindowEnd,
    bool OverBudget);

internal sealed record ObservationDto(
    string SourceKey,
    DateTimeOffset LastSeenAt,
    int MaxConsecutiveRefusals,
    int TotalRefusals,
    int TotalServerErrorStreak,
    int? LastStatusCode,
    string? LastPath,
    string? LastCountryCode,
    string? LastCity);

internal static class DtoMapper
{
    public static BlockDto ToDto(this BlockEntry b, DateTimeOffset now) => new(
        b.Id, b.SourceKey, b.Source == BlockSource.Operator ? "operator" : "engine", "address",
        b.CreatedAt, b.ExpiresAt, b.IsLive(now), b.Reason, b.RedirectTo, b.ConsecutiveRefusals,
        b.LastStatusCode, b.LastPath, b.LastUserAgent, b.LastCountryCode, b.LastCity);

    // The operator's list is one list (OPEN-66), so the row shape is one shape
    // whichever table it came from. A range carries no per-source evidence —
    // there is no source behind it yet — so those fields are null rather than
    // invented.
    public static BlockDto ToDto(this BlockStore.BlockRow row, DateTimeOffset now) => new(
        row.Id, row.Target, row.Source, row.IsRange ? "range" : "address",
        row.CreatedAt, row.ExpiresAt, row.IsLive(now), row.Reason, row.RedirectTo,
        row.Entry?.ConsecutiveRefusals, row.Entry?.LastStatusCode, row.Entry?.LastPath,
        row.Entry?.LastUserAgent, row.Entry?.LastCountryCode, row.Entry?.LastCity);
}
