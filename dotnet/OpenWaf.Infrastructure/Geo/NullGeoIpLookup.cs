namespace OpenWaf.Infrastructure.Geo;

/// <summary>No database configured. The geo pillar reads this as "off" —
/// missing geo data degrades to no policy, never to a rejection and never to a
/// 500.</summary>
public sealed class NullGeoIpLookup : IGeoIpLookup
{
    public static readonly NullGeoIpLookup Instance = new();
    public bool IsLoaded => false;
    public GeoDatabaseInfo? Info => null;
    public GeoIpResult LookupDetail(string? ip) => GeoIpResult.Unknown;
}
