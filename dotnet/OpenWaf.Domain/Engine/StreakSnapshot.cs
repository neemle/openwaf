namespace OpenWaf.Domain.Engine;

/// <summary>Immutable copy of a source's streak state, handed to the durable
/// writer and to the admin surface. Never a live <see cref="StreakState"/>.</summary>
public sealed record StreakSnapshot(
    string SourceKey,
    int MaxConsecutiveRefusals,
    int TotalRefusals,
    int MaxConsecutiveServerErrors,
    int? LastStatusCode,
    string? LastPath,
    string? LastUserAgent,
    string? LastCountryCode,
    string? LastCity,
    string? LastRegion,
    DateTimeOffset LastSeenAt);
