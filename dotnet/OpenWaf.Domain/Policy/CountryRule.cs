namespace OpenWaf.Domain.Policy;

/// <summary>One country's state in the geo pillar. Under DenyList a rule with
/// IsAllowed=false rejects; under AllowList only IsAllowed=true passes. The
/// same row serves both modes so the admin map has one thing to edit.</summary>
public sealed class CountryRule
{
    public string Code { get; init; } = string.Empty;

    public string? Name { get; set; }

    public bool IsAllowed { get; set; } = true;

    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}
