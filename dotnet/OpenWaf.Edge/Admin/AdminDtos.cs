using OpenWaf.Domain.Security;

namespace OpenWaf.Edge.Admin;

internal sealed record BlockDto(
    long Id,
    string SourceKey,
    string Source,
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
    double RateWindowSeconds);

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
    double? RateWindowSeconds);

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
        b.Id, b.SourceKey, b.Source == BlockSource.Operator ? "operator" : "engine",
        b.CreatedAt, b.ExpiresAt, b.IsLive(now), b.Reason, b.RedirectTo, b.ConsecutiveRefusals,
        b.LastStatusCode, b.LastPath, b.LastUserAgent, b.LastCountryCode, b.LastCity);
}
