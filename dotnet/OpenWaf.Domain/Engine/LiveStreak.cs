namespace OpenWaf.Domain.Engine;

/// <summary>
/// What the streak map holds for one source right now, in this process.
///
/// The <em>current</em> consecutive count is the point. The durable observation
/// row keeps only the maximum ever seen, which tells an operator what already
/// happened and says nothing about what is about to — and the number that
/// decides a ban is the current one, not the record.
/// </summary>
public sealed record LiveStreak(
    string SourceKey,
    int ConsecutiveRefusals,
    int ConsecutiveServerErrors,
    int? LastStatusCode,
    string? LastPath,
    string? LastCountryCode,
    DateTimeOffset LastSeenAt);
