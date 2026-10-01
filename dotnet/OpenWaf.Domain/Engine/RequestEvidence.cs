namespace OpenWaf.Domain.Engine;

/// <summary>What the edge remembers about the request that produced a
/// response. Truncated by the caller — these strings come from the wire.</summary>
public readonly record struct RequestEvidence(
    string? Path,
    string? UserAgent,
    string? CountryCode,
    string? City,
    string? Region);
