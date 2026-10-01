namespace OpenWaf.Infrastructure.Geo;

/// <summary>IP → location. Implementations must be thread-safe and cheap
/// enough to call on the request path (the bundled MMDB is memory-mapped, so
/// it is), and must never throw at a caller on that path.</summary>
public interface IGeoIpLookup
{
    bool IsLoaded { get; }
    GeoDatabaseInfo? Info { get; }
    GeoIpResult LookupDetail(string? ip);
    string? Lookup(string? ip) => LookupDetail(ip).CountryCode;
}
