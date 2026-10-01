using System.Net;
using MaxMind.GeoIP2;
using Microsoft.Extensions.Logging;
using OpenWaf.Domain.Engine;

namespace OpenWaf.Infrastructure.Geo;

/// <summary>
/// Reads the bundled MMDB (dbip-city-lite or GeoLite2 — same binary format).
///
/// Two rules the reference repo already established and this one keeps:
///  * the filename is not evidence. The file is routinely named
///    <c>GeoLite2-Country.mmdb</c> while being a city database, so the real
///    granularity comes from <see cref="MaxMind.Db.DatabaseReader.Metadata"/>'s
///    DatabaseType and nothing else;
///  * a lookup that cannot be answered returns Unknown. It never throws at the
///    request path and never becomes a rejection.
///
/// A missing or unreadable database degrades the whole geo pillar to off, with
/// one warning at startup, rather than failing every request.
/// </summary>
public sealed class MaxMindGeoIpLookup : IGeoIpLookup, IDisposable
{
    private readonly DatabaseReader? _reader;
    private readonly bool _supportsCity;

    public bool IsLoaded => _reader is not null;
    public GeoDatabaseInfo? Info { get; }

    public MaxMindGeoIpLookup(string? path, ILogger log)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            log.LogWarning("GeoIP: no database at {Path}; country policy is inert.", path ?? "(unset)");
            _reader = null;
            Info = null;
            return;
        }

        try
        {
            _reader = new DatabaseReader(path);
            var type = _reader.Metadata.DatabaseType;
            _supportsCity = type.Contains("City", StringComparison.OrdinalIgnoreCase);
            var built = _reader.Metadata.BuildDate;
            Info = new GeoDatabaseInfo(path, type, built == default ? null : new DateTimeOffset(built, TimeSpan.Zero), _supportsCity);
            log.LogInformation("GeoIP: loaded {Type} from {Path} (built {Built}).",
                type, path, built == default ? "unknown" : built.ToString("yyyy-MM-dd"));
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "GeoIP: could not open {Path}; country policy is inert.", path);
            _reader?.Dispose();
            _reader = null;
            Info = null;
        }
    }

    public GeoIpResult LookupDetail(string? ip)
    {
        if (_reader is null) return GeoIpResult.Unknown;
        if (!SourceKey.TryParse(ip, out _, out var normalized)) return GeoIpResult.Unknown;

        try
        {
            if (_supportsCity)
            {
                if (_reader.TryCity(normalized, out var city) && city is not null)
                {
                    return new GeoIpResult(
                        city.Country?.IsoCode,
                        city.City?.Name,
                        city.Subdivisions.Count > 0 ? city.Subdivisions[^1].IsoCode : null);
                }
                return GeoIpResult.Unknown;
            }

            if (_reader.TryCountry(normalized, out var country) && country is not null)
            {
                return new GeoIpResult(country.Country?.IsoCode);
            }
            return GeoIpResult.Unknown;
        }
        catch (ArgumentException)
        {
            return GeoIpResult.Unknown;
        }
        catch (Exception)
        {
            // A malformed record in the database must not become a 500.
            return GeoIpResult.Unknown;
        }
    }

    public void Dispose() => _reader?.Dispose();
}
