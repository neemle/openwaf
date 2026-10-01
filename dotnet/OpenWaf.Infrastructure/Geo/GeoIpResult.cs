namespace OpenWaf.Infrastructure.Geo;

/// <summary>An IP's resolved location. Every field is nullable because a
/// geo answer is a probabilistic claim about an address, not a fact about a
/// person — private ranges, reserved ranges and unlisted blocks resolve to
/// nothing, and the caller has to be able to tell "unknown" from "somewhere".</summary>
public sealed record GeoIpResult(string? CountryCode, string? City = null, string? Region = null)
{
    public static readonly GeoIpResult Unknown = new(CountryCode: null);
    public bool IsKnown => !string.IsNullOrWhiteSpace(CountryCode);
}
