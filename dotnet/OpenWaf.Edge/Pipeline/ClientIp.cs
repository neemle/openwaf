using OpenWaf.Domain.Engine;

namespace OpenWaf.Edge.Pipeline;

/// <summary>
/// Which address the edge treats as the source.
///
/// Trusting <c>X-Forwarded-For</c> is what makes the WAF work behind a CDN,
/// and it is also the single easiest way to make a ban list useless: if the
/// header is attacker-controlled, every request gets a fresh source key and no
/// streak ever reaches the threshold. So it is opt-in, and the operator is
/// expected to pair it with the CDN's own IP allowlist.
/// </summary>
public static class ClientIp
{
    public static string? Resolve(HttpContext ctx, bool trustProxyHeaders)
    {
        if (trustProxyHeaders)
        {
            var cf = ctx.Request.Headers["CF-Connecting-IP"].ToString();
            if (SourceKey.TryParse(cf, out _, out _)) return cf.Trim();

            var real = ctx.Request.Headers["X-Real-IP"].ToString();
            if (SourceKey.TryParse(real, out _, out _)) return real.Trim();

            var xff = ctx.Request.Headers["X-Forwarded-For"].ToString();
            if (!string.IsNullOrWhiteSpace(xff))
            {
                foreach (var hop in xff.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Reverse())
                {
                    if (SourceKey.TryParse(hop, out _, out _)) return hop;
                }
            }
        }

        return ctx.Connection.RemoteIpAddress?.ToString();
    }

    /// <summary>Country as reported by an edge in front of us, when there is
    /// one. Preferred over our own MMDB because it was resolved by whoever is
    /// closest to the client.</summary>
    public static string? HeaderCountry(HttpContext ctx)
    {
        var cf = ctx.Request.Headers["CF-IPCountry"].ToString();
        return string.IsNullOrWhiteSpace(cf) || cf.Length != 2 ? null : cf.Trim().ToUpperInvariant();
    }
}
