using System.Net;
using System.Net.Sockets;

namespace OpenWaf.Domain.Engine;

/// <summary>
/// CIDR / address matching for the allowlist. The allowlist is evaluated
/// against the raw peer address rather than the normalised source key, so an
/// operator can write "198.51.100.0/24" and mean exactly that, without having
/// to know the engine's key granularity.
/// </summary>
public static class NetworkMatch
{
    public static bool Matches(string? address, string match)
    {
        if (string.IsNullOrWhiteSpace(address) || string.IsNullOrWhiteSpace(match)) return false;

        var slash = match.IndexOf('/');
        if (slash < 0)
        {
            return SourceKey.TryParse(address, out _, out var a)
                && SourceKey.TryParse(match, out _, out var b)
                && a.Equals(b);
        }

        var networkPart = match[..slash];
        if (!SourceKey.TryParse(address, out _, out var addr)) return false;
        if (!IPAddress.TryParse(networkPart.Trim(), out var network)) return false;
        if (!int.TryParse(match[(slash + 1)..].Trim(), out var prefix)) return false;

        if (addr.AddressFamily != network.AddressFamily)
        {
            // A v6 address written in mapped form against a v4 rule (and the
            // reverse) is a common operator typo; compare the mapped forms.
            if (addr.IsIPv4MappedToIPv6 && network.AddressFamily == AddressFamily.InterNetwork)
                addr = addr.MapToIPv4();
            else if (network.IsIPv4MappedToIPv6 && addr.AddressFamily == AddressFamily.InterNetwork)
                network = network.MapToIPv4();
            else
                return false;
        }

        if (prefix < 0) return false;
        var max = addr.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefix > max) return false;

        var masked = SourceKey.Mask(network, prefix);
        var addrMasked = SourceKey.Mask(addr, prefix);
        return masked.Equals(addrMasked);
    }
}
